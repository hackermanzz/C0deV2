from codevisor.pipeline.archive_intake import MAX_MEMBER_BYTES, extract_php_archive
from collections import defaultdict
from codevisor.analysis.control_flow import build_control_flow
from urllib.parse import quote, unquote
from codevisor.pipeline.helper import (
    get_self_filename,
    file_func_map_to_directory_structure,
    get_variable_trace_query,
    dataframe_to_dictionary,
)
from codevisor.analysis.vld import VldCompileError, generate_vld
from graphviz.backend import ExecutableNotFound
import os, json, re, lxml.etree, copy, subprocess, hashlib
from pathlib import Path
from codevisor.analysis import routes as route
from codevisor.analysis.instruction_model import InstructionModelError, build_model
from codevisor.pipeline.explorer_artifacts import enqueue_model_review, stage_model_review, write_explorer_artifacts
from codevisor.review.finding_summary import enqueue_summary
from codevisor.review.finding_triage import enqueue_triage
from codevisor.review.review_protocol import CLAUDE_CODE_PROVIDERS
from codevisor.review.validator_review import enqueue_validator_review
from codevisor.analysis.review_model import build_review_model
from codevisor.pipeline.rendering import GRAPH_LIBRARY, V_LIBRARY, aggregate_fits, aggregate_limit_marker, graph_ext
from codevisor.pipeline.revision_store import RevisionError, RevisionInputError, RevisionStore, publish_owner
from codevisor.analysis.vuln_scan import package_folders
from codevisor.sandbox.site_sandbox import effective_type, record_project


def resubmit_file(file, upload_folder=None, owner=None, revision_id=None, review_provider="local", render_mode="classic",
                  review_model=None):
    if revision_id is not None:
        source = Path(file)
        store = RevisionStore(source.parent.parent)
        deferred = render_mode == "studio" and review_provider != "off"
        with store.process(source, owner, revision_id):
            destination = _analyze_upload(file, upload_folder, "off" if deferred else review_provider, render_mode)
            if destination == -1:
                raise RevisionError("Analysis could not render the revision.")
            ticket = stage_model_review(Path(destination), review_provider, review_model, revision_id) if deferred else None
            store.publish(revision_id, Path(destination), owner)
        if ticket:
            enqueue_model_review(Path(destination), owner, ticket)
        if review_provider in CLAUDE_CODE_PROVIDERS and review_model:
            # The static revision and its findings are published. Triage is an explicit per-submission choice.
            # The validator review runs first and starts the summary and triage when it ends.
            if not enqueue_validator_review(Path(destination), owner, review_provider, review_model, chain=True):
                enqueue_summary(Path(destination), owner, review_provider, review_model)
                enqueue_triage(Path(destination), owner, review_provider, review_model)
        return destination

    destination = _analyze_upload(file, upload_folder, review_provider, render_mode)
    if destination != -1 and owner is not None:
        publish_owner(Path(destination), owner)
    return destination


def _analyze_upload(file, upload_folder, review_provider, render_mode):
    dst_folder = extract_files(file, review_provider=review_provider)

    if dst_folder == -1:
        return dst_folder

    if render_mode == "studio":
        (Path(dst_folder) / ".studio-only").touch()
        return dst_folder

    new_folder = os.path.split(dst_folder)[-1]
    folder_path = os.path.join(upload_folder, new_folder) if upload_folder else dst_folder
    render_result = view_graph(new_folder, -1, folder_path, True)
    if type(render_result) is str:
        print("Error: ", render_result)
        return -1
    routes_result = view_graph(new_folder, 0, folder_path, True)
    if isinstance(routes_result, str):
        print("Error: ", routes_result)
        return -1

    return dst_folder


def gen_route(folder_name, framework, vld_file):
    JSON_route = route.get_routes(folder_name, framework, vld_file)
    return JSON_route


def get_php_files(handle):
    """Returns list of php files from recursively searching folder provided"""
    paths = []
    for root, _, names in os.walk(handle):
        paths.extend(os.path.join(root, name) for name in names if name.lower().endswith(".php"))
    return paths


def generate_data(php_handle, vld_handle, first_id=1, project_root=None, *, write=True):
    """Extracts data from provided php and vld txt file
    Writes data to json file
    """

    #! ===============================================================
    #! Definitions
    #! ===============================================================
    # * Persist function id across php files

    # * Generates page_url for (null) functions

    page_url = get_self_filename(php_handle, True)

    # * Define JSON Object structure
    J_data = {
        "function": [],
        "page": {
            "url": page_url,
            "source": [],
            "destination": [],
        },
    }

    html_code_blocks = []

    html_parser = lxml.etree.HTMLParser()

    #! ===============================================================
    #! File Operations
    #! ===============================================================

    # * Extract data from PHP file
    with open(php_handle, "r", errors="replace") as php_file:
        page_content = php_file.read()

        # * Use regular expressions to find PHP code blocks
        blocks = re.findall(
            r"([\s\S]*?)(?:(<\?php[\s\S]+?\?>)|\Z)", page_content, re.DOTALL
        )

        # * Use regular expressions to find HTML code blocks
        html_code_blocks.extend(capture[0] for capture in blocks)

        # * use iterators and stack?
        page_content = page_content.split("\n")

    # * Extract data from vld output
    with open(vld_handle, "r", encoding="utf-8") as php_file:
        str_vld_output = php_file.read()

    # * Compiling regex to look for class definition in opcode dump
    class_block_regex = re.compile(
        r"Class ([a-zA-Z_\x80-\xff][a-zA-Z0-9_\x80-\xff\\]*):\n([\s\S]+?)\nEnd of class \1"
    )

    class_blocks = re.findall(class_block_regex, str_vld_output)

    # *Removes class definitions with their functions to obtain functions that don't belong to a class
    class_blocks.append((None, re.sub(class_block_regex, "", str_vld_output)))

    null_code_lines = set()
    function_file_map = {}
    capture_regex = re.compile(
        r"(?:Function ([a-zA-Z_\x80-\xff][a-zA-Z0-9_\x80-\xff]*):\n)?Finding entry points\n(?:(?:Found catch point at position: \d+\n)?Branch analysis from position: \d+\n(?:\d+ jumps found. \(Code = \d+\) (?:Position \d+ = -?\d+,? ?)+\n)?)+filename: +((?:\/[^\/\n]+)+)\nfunction name:  ([a-zA-Z_\x80-\xff][a-zA-Z0-9_\x80-\xff]*|\(null\))\nnumber of ops:  (\d+)\ncompiled vars: +((?:!\d+ = \$\w+,? *)+|none)\nline      #\* E I O op {27}fetch {10}ext  return  operands\n-+\n((?:[ \S]+\n)+)"
    )
    listings = [(name, capture_regex.findall(block)) for name, block in class_blocks]
    for _, functions_data_raw in listings:
        for f in functions_data_raw:
            code_block = []

            if f[2] == "(null)":
                continue
            else:
                yes = f[5].split("\n")
                for i in yes:
                    if len(i[0:5].strip()) > 0:
                        code_block.append(int(i[0:5].strip()))
            if len(code_block) > 0:
                null_code_lines.update(range(min(code_block), max(code_block) + 1))

    closing = max(null_code_lines, default=0) + 1
    # ! Parsing VLD file dump
    for class_name, functions_data_raw in listings:
        for f in functions_data_raw:

            # * Stores the parsed vld output for the current function
            function_data = {}

            extracted_func_data = {"ID": first_id + len(function_file_map)}

            extracted_func_data["Depends"] = []
            extracted_func_data["Exports"] = []
            extracted_func_data["Class"] = "" if class_name is None else class_name
            # If function belongs to a class, prepend the class name with a . as separator
            if f[0] == f[2].lower() and class_name is not None:
                function_data["Name"] = class_name + "." + f[2]
            else:
                # If function name == (null), refers to code not belonging to a function
                # Rename to the path of the file relative to uploaded folder
                if f[2] != "(null)":
                    function_data["Name"] = f[2]

                else:
                    function_data["Name"] = page_url
                    # Extraction of required elements from HTML DOM
                    links = []
                    while len(html_code_blocks) > 0:
                        # Parse DOM into XML to use xpath for searching specific elements
                        html_tree = lxml.etree.fromstring(
                            html_code_blocks.pop(0), html_parser
                        )

                        if html_tree is None:
                            continue
                        # Get all links referenced by html
                        for element in html_tree.xpath("//a|//img|//link|//form"):
                            for key, value in element.attrib.items():
                                if key in ["href", "src", "action"]:
                                    link_info = {
                                        "element": element.tag,
                                        "text": lxml.etree.tostring(element),
                                        "Method": element.attrib.get(
                                            "method", "GET"
                                        ).upper(),
                                        "Url": value if value != "" else page_url,
                                    }
                                    if (link_info["Method"], link_info["Url"]) not in [
                                        (l["Method"], l["Url"]) for l in links
                                    ]:
                                        links.append(link_info)
                    # Sort links into dependencies and exports based on their respective element
                    for link in links:
                        if link["element"] == "img":
                            J_data["page"]["source"].append(
                                {
                                    key: link[key]
                                    for key in ("Method", "Url", "Route")
                                    if key in link
                                }
                            )
                        elif link["element"] in ["form", "a"]:
                            J_data["page"]["destination"].append(
                                {
                                    key: link[key]
                                    for key in ("Method", "Url", "Route")
                                    if key in link
                                }
                            )
                    J_data["page"]["url"] = [page_url, extracted_func_data["ID"]]

            extracted_func_data["Name"] = function_data["Name"]

            function_data["op_count"] = int(f[3])
            function_data["compiled_vars"] = f[4].split(", ")
            function_data["op"] = []
            ops = f[5].strip("\n").split("\n")

            # Track the last referenced php file line for each php operation
            php_line = 0
            # Tracks objects declared to locate methods and its corresponding class
            track_object = []

            for o in ops:
                function_data["op"].append({})

                # If line is defined, update the php line the following operations belongs to
                if o[0:5].strip().isdigit():
                    php_line = int(o[0:5])

                op_id = int(o[6:11])

                function_data["op"][op_id]["php_line"] = php_line
                function_data["op"][op_id]["unreachable"] = o[11] != "*"
                function_data["op"][op_id]["E_flag"] = o[13] == "E"
                function_data["op"][op_id]["I flag"] = o[15] == ">"
                function_data["op"][op_id]["O flag"] = o[17] == ">"
                function_data["op"][op_id]["operation"] = o[19:47].strip()
                function_data["op"][op_id]["fetch"] = o[48:62].strip()
                function_data["op"][op_id]["ext"] = (
                    int(o[65:67]) if o[65:67].isdigit() else None
                )
                function_data["op"][op_id]["return"] = o[68:74].strip(" ")
                function_data["op"][op_id]["operands"] = o[76:]

                # Variable tracking
                if len(track_object) > 0:
                    for object in track_object:
                        # copy of object["vars"] is used as it will be updated each iteration with related variables
                        for v in object["vars"].copy():
                            related_vars = []
                            for operand in function_data["op"][op_id]["operands"].split(
                                ","
                            ):
                                operand = operand.strip(" '")
                                if operand.startswith(("$", "!")):
                                    related_vars.append(operand)
                            if v in related_vars:
                                object["vars"].update(related_vars)

                if function_data["op"][op_id]["operation"] in [
                    "INIT_FCALL",
                    "INIT_FCALL_BY_NAME",
                ]:
                    extracted_func_data["Depends"].append(
                        [function_data["op"][op_id]["operands"].strip("'"), php_line]
                    )

                elif function_data["op"][op_id]["operation"] in [
                    "INIT_METHOD_CALL",
                    "INIT_STATIC_METHOD_CALL",
                ]:
                    method_operands = function_data["op"][op_id]["operands"].split(",")
                    method_name = method_operands[-1].strip("' ")
                    for operand in method_operands:
                        for object in track_object:
                            if operand in object["vars"]:
                                method_name = (
                                    object.get("class", "") + "." + method_name
                                )
                    extracted_func_data["Depends"].append([method_name, php_line])

                elif (
                    function_data["op"][op_id]["operation"] == "RETURN"
                    and function_data["op"][op_id]["O flag"]
                ):
                    extracted_func_data["Exports"].append(
                        function_data["op"][op_id]["operands"].strip('"')
                    )

                elif function_data["op"][op_id]["operation"] == "NEW":
                    new_class = function_data["op"][op_id]["operands"].strip("'")
                    track_object.append(
                        {
                            "class": new_class,
                            "vars": {function_data["op"][op_id]["return"]},
                        }
                    )

            # Get all lines from php source file that are relevant to this function
            extracted_func_data["Lines"] = {}

            c_class_def_regex = re.compile(r"class\s+[0-9a-zA-Z\_\-]+\s*.*\s*{")
            c_function_def_regex = re.compile(
                r"function\s+[\_a-zA-Z0-9\-]*\([a-zA-Z0-9\$\_\-]*\)"
            )
            c_p_function_def_regex = re.compile(
                r"public\s+function\s+[\_a-zA-Z0-9\-]*\(\)"
            )
            c_pr_function_def_regex = re.compile(
                r"private\s+function\s+[\_a-zA-Z0-9\-]*\(\)"
            )
            for i in range(max(1, function_data["op"][0]["php_line"]), min(php_line, len(page_content)) + 1):
                s_php_line_content = page_content[i - 1].strip()
                php_line_content = [s_php_line_content]
                # Remove any lines that are just newlines
                if len(s_php_line_content) != 0:
                    # If the line starts with #, the whole line thereafter will be a comment
                    if s_php_line_content[0] == "#":
                        continue
                    # If the line starts with //, the whole line thereafter will be a comment as well
                    elif s_php_line_content[0:2] == "//":
                        continue
                    for f, line in extracted_func_data["Depends"]:
                        if line == i:
                            php_line_content.append(f)

                    if len(null_code_lines) > 0:
                        if extracted_func_data["Name"] == page_url:

                            c_class_def_regex = re.compile(
                                r"class\s+[0-9a-zA-Z\_\-]+\s+"
                            )
                            c_function_def_regex = re.compile(
                                r"function\s+[\_a-zA-Z0-9\-]*\(\)"
                                r"function\s+[\_a-zA-Z0-9\-]*\([a-zA-Z0-9\$\_\-]*\)"
                            )
                            c_p_function_def_regex = re.compile(
                                r"public\s+function\s+[\_a-zA-Z0-9\-]*\(\)"
                            )
                            c_pr_function_def_regex = re.compile(
                                r"private\s+function\s+[\_a-zA-Z0-9\-]*\(\)"
                            )

                            match_class = re.search(
                                c_class_def_regex, s_php_line_content
                            )
                            match_function = re.search(
                                c_function_def_regex, s_php_line_content
                            )
                            match_public = re.search(
                                c_p_function_def_regex, s_php_line_content
                            )
                            match_private = re.search(
                                c_pr_function_def_regex, s_php_line_content
                            )

                            if (
                                i not in null_code_lines
                                and not match_class
                                and not match_function
                                and not match_public
                                and not match_private
                                and (i != closing or len(php_line_content) > 1)
                            ):
                                extracted_func_data["Lines"][i] = php_line_content
                        else:
                            extracted_func_data["Lines"][i] = php_line_content
                    else:
                        extracted_func_data["Lines"][i] = php_line_content

            # Function to file mapping
            function_file_map[extracted_func_data["ID"]] = (
                f"{function_data['Name']}",
                f"{page_url}",
            )
            J_data["function"].append(extracted_func_data)

    # current line number of the vld output document
    listing_count = len(re.findall(r"^function name: +", str_vld_output, re.MULTILINE))
    if len(function_file_map) != listing_count:
        raise ValueError(f"Unsupported VLD listing for {page_url}: parsed {len(function_file_map)} of {listing_count} scopes")
    if not any(item["Name"] == page_url for item in J_data["function"]):
        raise ValueError(f"Unsupported VLD listing for {page_url}: missing file scope")
    J_data["function"] = findend(J_data)
    if write:
        _write_file_analysis(php_handle, vld_handle, project_root, J_data)
    return J_data["function"], J_data["page"], function_file_map


def _write_file_analysis(source, listing, project_root, data):
    sidecar = Path(listing).with_suffix(".json")
    reserved = {
        "analysis.json", "instructions.json", "control_flow.json", "review.json", "functions.json", "func_file.json",
        "627main.json", "security.json",
    }
    if project_root and sidecar.parent.resolve() == Path(project_root).resolve() and sidecar.name.lower() in reserved:
        sidecar = Path(str(source) + ".json")
    with sidecar.open("w", encoding="utf-8") as output:
        json.dump(data, output, indent=2)


def findend(json_output):
    # Finds the end of conditions and loops by checking for semicolons
    # If after for or if no curly bracket, only accept 1 semicolon
    # If find a open curly bracket, find for end
    # Do FIFO method to account for nested conditions
    # Does not work if curly bracket starts more than 1 line from condition

    # open_curly_pattern = r"{(?=(?:[^\"\']*\"[^\"\']*\")*[^\"\']*$)"
    # close_curly_pattern = r"}(?=(?:[^\"\']*\"[^\"\']*\")*[^\"\']*$)"
    open_curly_pattern = r"{"
    close_curly_pattern = r"}"
    condition_pattern = r"(?i)^\s*\}?\s*((if|elseif|for|foreach|while|do|switch)|(?:else|case))(?![a-zA-Z0-9]+)\s*(?(2)\(|)"
    while_pattern = r"(?i)while\s*\(.*\)\s*\;"
    break_pattern = r"(?i)break;"
    empty_pattern = r"^\s+$"

    open_curly_compile = re.compile(open_curly_pattern)
    close_curly_compile = re.compile(close_curly_pattern)
    condition_compile = re.compile(condition_pattern)
    while_compile = re.compile(while_pattern)
    break_compile = re.compile(break_pattern)
    empty_compile = re.compile(empty_pattern)

    output_json = {}
    output_json["function"] = []

    start_line = ""

    for functions in json_output["function"]:
        final_function = {}
        temp_dict_list = []
        in_condition = 0
        condition_name = ""
        condition_counter = 0
        single_line_block = False  # Denotes that the current line has been processed due to being part of a conditional block without {}
        open_stack = []
        final_function["ID"] = functions["ID"]
        final_function["Name"] = functions["Name"]
        final_function["Depends"] = functions["Depends"]
        final_function["Exports"] = functions["Exports"]
        final_function["Class"] = functions["Class"]
        final_function["Lines"] = {}

        for line_num in functions["Lines"].keys():
            line = functions["Lines"][line_num][0]
            # Current line was handled by the previous line, skip to prevent duplicate lines
            if single_line_block:

                single_line_block = False
                continue
            if re.match(empty_compile, line) == None:

                last_line_check = False

                if (
                    re.search(close_curly_compile, line)
                    or re.search(while_compile, line)
                    or re.search(break_compile, line)
                ) and in_condition > 0:
                    if len(open_stack) > 0:

                        if re.match(condition_compile, line) == None or re.search(
                            while_compile, line
                        ):
                            (temp_dict_list[-1])[line_num] = functions["Lines"][
                                line_num
                            ]

                        last_line_check = True
                        temp = temp_dict_list.pop(-1)

                        in_condition -= 1

                        if in_condition == 0:
                            final_function["Lines"][condition_name] = copy.deepcopy(
                                temp
                            )

                        else:
                            temp_dict_list[-1][condition_name] = copy.deepcopy(temp)

                        condition_name = "-".join(condition_name.split("-")[:-1])

                if (condition_match := re.match(condition_compile, line)) and re.search(
                    while_compile, line
                ) == None:
                    condition_name = (
                        condition_name
                        + "-"
                        + re.match(condition_compile, line).group(1).strip().strip("(")
                        + "+"
                        + str(condition_counter)
                    )

                    condition_counter += 1
                    if in_condition > 0:
                        temp_dict_list[-1][condition_name] = {}
                    temp_dict_list.append({line_num: functions["Lines"][line_num]})

                    # Finds program control keywords that do not have a {} block
                    # treat such cases as a one-liner block that ends when a semicolon is reached
                    # TODO: Include nested one-liner statement in the same line as if-else/for/while declaration
                    if re.search(open_curly_compile, line) == None and re.match(
                        r".*?;\s*$", functions["Lines"].get(line_num + 1, [""])[0]
                    ):
                        single_line_block = True  # lookaheead and add the next line into the current conditional block
                        if not last_line_check:
                            (temp_dict_list[-1])[line_num] = functions["Lines"][
                                line_num
                            ]
                            (temp_dict_list[-1])[line_num + 1] = functions["Lines"][
                                line_num + 1
                            ]
                            last_line_check = False
                            # The whole conditional block has been read
                            temp = temp_dict_list.pop(-1)
                            if in_condition == 0:
                                final_function["Lines"][condition_name] = copy.deepcopy(
                                    temp
                                )
                            else:
                                temp_dict_list[-1][condition_name] = copy.deepcopy(temp)

                            condition_name = "-".join(condition_name.split("-")[:-1])
                        continue

                    in_condition += 1

                if in_condition > 0:
                    if not last_line_check:
                        (temp_dict_list[-1])[line_num] = functions["Lines"][line_num]
                        last_line_check = False

                else:
                    if not last_line_check:
                        final_function["Lines"][line_num] = functions["Lines"][line_num]
                        last_line_check = False

                if re.search(open_curly_compile, line):
                    open_stack.append(line_num)

        output_json["function"].append(final_function)
    #     json_data = json.dumps(output_json, indent=2)
    # with open("./output1.json", "w") as json_dump:
    #     json_dump.write(json_data)
    return output_json["function"]


def _graph_scope_name(scope, page_name):
    if scope["kind"] == "file":
        return page_name
    if scope["kind"] == "method":
        return scope["name"].replace("::", ".", 1)
    return scope["name"]


def _scope_source_rows(scope, source_lines):
    if scope["kind"] != "file" and scope["span"] is not None:
        span = scope["span"]
        numbers = range(span["start_line"], span["end_line"] + 1)
    else:
        numbers = sorted({instruction["line"] for instruction in scope["instructions"] if instruction["span"]})
    return {
        number: [source_lines[number - 1].strip()]
        for number in numbers
        if 1 <= number <= len(source_lines) and source_lines[number - 1].strip()
    }


def _file_graph_projection(source, dump, project_root, scopes, source_lines, diagnostics):
    """Keep legacy line groups and route hints where the existing parser recognizes the file."""
    page_name = get_self_filename(str(source), True)
    legacy_by_name = defaultdict(list)
    page = {"source": [], "destination": []}
    try:
        legacy_functions, page, _ = generate_data(str(source), str(dump), project_root=project_root, write=False)
    except (ValueError, IndexError):
        # The typed model already validated the listing. Some valid scopes do not
        # match the legacy parser or its source-line grouping assumptions.
        pass
    else:
        for function in legacy_functions:
            legacy_by_name[function["Name"].casefold()].append(function)

    functions = []
    used_fallback = False
    for scope in scopes:
        name = _graph_scope_name(scope, page_name)
        matches = legacy_by_name[name.casefold()]
        if len(matches) == 1 and scope["kind"] != "closure":
            function = matches.pop()
        else:
            used_fallback = True
            function = {"Exports": [
                op["operands"].strip('"') for op in scope["instructions"]
                if op["opcode"] == "RETURN" and op["flags"]["outgoing"]
            ], "Lines": _scope_source_rows(scope, source_lines)}
        function.update({"ID": scope["id"], "Name": name,
                         "Class": scope["name"].partition("::")[0] if scope["kind"] == "method" else ""})
        if scope["kind"] == "file":
            page["url"] = [page_name, scope["id"]]
        functions.append(function)

    if used_fallback:
        diagnostics.append({"path": scopes[0]["path"], "code": "graph_source_rows",
                            "message": "Some scopes show source rows without legacy control grouping."})
    return functions, page


def _project_calls(function, calls, source_lines, target_ids):
    rows = {}

    def collect(lines):
        for number, row in lines.items():
            if isinstance(row, dict):
                collect(row)
            else:
                row[1:] = []
                rows[int(number)] = row

    lines = function["Lines"]
    collect(lines)
    function["Depends"] = []
    for call in calls:
        number = call["span"]["start_line"]
        spelling = call["spelling"]
        if number not in rows:
            rows[number] = lines[number] = [source_lines[number - 1].strip()]
        target = target_ids[call["targets"][0]] if target_ids is not None and call["status"] == "resolved" else None
        rows[number].append(spelling if target is None else target)
        function["Depends"].append([spelling, number if target is None else target])


MAX_COMPILE_SKIPPED = 50


def extract_files(file_handle, *, review_provider="local"):
    """Analyze the submitted sources in stable order, propagating file failures to RQ."""
    destination_folder, filename = os.path.split(file_handle)
    if not destination_folder or not filename:
        return -1
    if filename.casefold().endswith(".zip"):
        files = get_php_files(extract_php_archive(file_handle, destination_folder))
    else:
        files = [file_handle]

    if not files:
        raise ValueError("Upload contains no supported PHP sources")

    # The project type is known before the models are built: they are large, and the scan of a standalone application
    # does not use its Composer packages.
    _record_upload(file_handle)
    record = record_project(destination_folder, file_handle)
    packages = []
    if record is not None and effective_type(record) == "standalone":
        relative = {Path(os.path.relpath(source, destination_folder)).as_posix(): source for source in files}
        packages = package_folders(relative)
        files = [source for path, source in relative.items() if not path.startswith(tuple(packages))]

    source_files = {}
    compile_skipped = []  # files PHP cannot compile (often legacy vendor code); left out, not fatal
    compile_skipped_total = 0

    def inputs():
        nonlocal compile_skipped_total
        first_error = None
        for source in sorted(files):
            if os.path.getsize(source) > MAX_MEMBER_BYTES:
                raise ValueError("PHP source exceeds the single-file size limit")
            try:
                dump = Path(generate_vld(source))
            except VldCompileError as error:
                first_error = first_error or error
                compile_skipped_total += 1
                if len(compile_skipped) < MAX_COMPILE_SKIPPED:
                    relative = Path(os.path.relpath(source, destination_folder)).as_posix()
                    detail = error.detail.replace(str(Path(source).absolute()), relative)
                    detail = detail.replace(destination_folder + os.sep, "")
                    compile_skipped.append({"path": relative, "error": detail[:200]})
                continue
            relative = Path(os.path.relpath(source, destination_folder)).as_posix()
            source_files[relative] = (source, dump)
            yield relative, Path(source).read_bytes(), dump.read_text(encoding="utf-8")
        if not source_files and first_error:
            raise first_error

    try:
        model = build_model(inputs())
    except InstructionModelError as error:
        raise RevisionInputError(str(error)) from error
    control_flow = build_control_flow(model)

    scopes_for_file = defaultdict(list)
    for scope in model["scopes"]:
        scopes_for_file[scope["path"]].append(scope)
    calls_for_scope = defaultdict(list)
    for call in model["calls"]:
        calls_for_scope[call["caller_key"]].append(call)
    target_ids = {scope["key"]: scope["id"] for scope in model["scopes"]}
    source_digests = {source["path"]: source["sha256"] for source in model["sources"]}

    sources = []
    functions = []
    function_file_map = {}
    webapp_routes = {"Routes": []}
    pages = []
    framework_found = 0
    for relative, (source, dump) in source_files.items():
        routes, framework_found = route.get_routes(source, framework_found)
        if routes:
            webapp_routes["Routes"].extend(routes)
        scopes = scopes_for_file[relative]
        source_lines = Path(source).read_text(encoding="utf-8", errors="replace").split("\n")
        file_functions, page = _file_graph_projection(
            source, dump, destination_folder, scopes, source_lines, model["diagnostics"],
        )
        for scope, function in zip(scopes, file_functions, strict=True):
            _project_calls(function, calls_for_scope[scope["key"]], source_lines, None)
            function_file_map[scope["id"]] = (function["Name"], page["url"][0])
        _write_file_analysis(source, dump, destination_folder, {"function": file_functions, "page": page})

        for scope, function in zip(scopes, file_functions, strict=True):
            _project_calls(function, calls_for_scope[scope["key"]], source_lines, target_ids)
        functions.extend(file_functions)
        pages.append(page)
        sources.append({"path": relative, "sha256": source_digests[relative],
                        "function_ids": [scope["id"] for scope in scopes]})

    webapp_routes["Routes"].extend(pages)
    with open(os.path.join(destination_folder, "functions.json"), "w") as output:
        json.dump({"function": functions}, output)
    with open(os.path.join(destination_folder, "627main.json"), "w") as f:
        f.write(json.dumps(webapp_routes))
    with open(os.path.join(destination_folder, "func_file.json"), "w") as f:
        f.write(json.dumps(function_file_map))
    with open(os.path.join(destination_folder, "analysis.json"), "w") as output:
        json.dump({"schema": 1, "sources": sources, "compile_skipped": compile_skipped,
                   "compile_skipped_total": compile_skipped_total, "packages": packages}, output, indent=2)
    with open(os.path.join(destination_folder, "instructions.json"), "w", encoding="utf-8") as output:
        json.dump(model, output, separators=(",", ":"))
    with open(os.path.join(destination_folder, "control_flow.json"), "w", encoding="utf-8") as output:
        json.dump(control_flow, output, separators=(",", ":"))
    review = build_review_model(model, control_flow)
    with open(os.path.join(destination_folder, "review.json"), "w", encoding="utf-8") as output:
        json.dump(review, output, separators=(",", ":"))
    write_explorer_artifacts(destination_folder, model, control_flow, review, review_provider)
    return destination_folder


def _record_upload(file_handle):
    # The worker compares the retained original with this digest before any dynamic confirmation run.
    digest, size = hashlib.sha256(), 0
    with open(file_handle, "rb") as handle:
        while block := handle.read(1 << 20):
            digest.update(block)
            size += len(block)
    record = {"schema": 1, "file": os.path.basename(file_handle), "sha256": digest.hexdigest(), "bytes": size}
    with open(os.path.join(os.path.dirname(file_handle), ".upload.json"), "w", encoding="utf-8") as output:
        json.dump(record, output, separators=(",", ":"))


def view_graph(filename, func_id, folder_path, regenerate=False, *, allow_render=True):
    folder = Path(folder_path)
    try:
        with (folder / "func_file.json").open(encoding="utf-8") as stream:
            function_map = json.load(stream)
        functions = V_LIBRARY.get_data(folder / "functions.json", "function")
        if func_id > len(functions):
            return "No such function in this project"

        if func_id > 0:
            relevant_functions = [functions[func_id - 1]]
        elif func_id == 0:
            relevant_functions = []
        else:
            relevant_functions = functions
            func_id = "All"
    except FileNotFoundError:
        return f"JSON file not found for {filename}"

    names = [("Routes", None), *function_map.values()]
    directory_map = file_func_map_to_directory_structure(names)
    queries, _ = get_variable_trace_query(folder / "security.csv")
    traces = dataframe_to_dictionary(queries, "queryName", "list", ["edges", "generate_functions"])
    graph_name = f"{func_id}.{graph_ext}"
    output = folder / "graphs" / graph_name
    all_path = output.with_name(f"All.{graph_ext}")
    revision = quote(filename, safe="")
    if GRAPH_LIBRARY == "python_viz":
        graph_url = f"/rendered_graph/{revision}/{graph_name}"
    else:
        graph_url = f"/uploads/user_upload/{revision}/graphs/{graph_name}"

    if not allow_render or (not regenerate and output.is_file()):
        return graph_url if output.is_file() else None, directory_map, func_id, traces, all_path.is_file()

    is_aggregate = func_id == "All"
    include_aggregate = not is_aggregate or aggregate_fits(relevant_functions)
    try:
        if func_id == 0:
            route_data = V_LIBRARY.get_data(folder / "627main.json", "Routes")
        else:
            route_data = None
        if GRAPH_LIBRARY == "python_viz":
            V_LIBRARY.render_graph(
                output, functions=relevant_functions, routes=route_data,
                include_aggregate=include_aggregate,
            )
        elif route_data is not None:
            route_graph = V_LIBRARY.map_route(route_data, str(folder))
            route_graph.render(
                filename=output.stem, directory=str(output.parent), cleanup=True,
                format="svg", engine="neato",
            )
        else:
            scopes_graph = V_LIBRARY.generate_graphviz_dot(
                relevant_functions, str(folder), include_aggregate=include_aggregate,
            )
            if include_aggregate:
                dot_graph = V_LIBRARY.create_graph(rank="TB", engine="dot")
                dot_graph.subgraph(scopes_graph)
                dot_path = dot_graph.save(filename=str(output) + ".dot")
                try:
                    subprocess.run(["dot", "-Tsvg", dot_path, "-o", str(output)],
                                   timeout=300, check=True)
                except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as error:
                    # The workstation's GNU timeout wrapper reports 124 at its deadline.
                    if not is_aggregate or (
                        isinstance(error, subprocess.CalledProcessError) and error.returncode != 124
                    ):
                        raise
                    include_aggregate = False
    except FileNotFoundError as error:
        if func_id == 0 and not (folder / "627main.json").is_file():
            return f"JSON file not found for {filename}"
        raise RuntimeError("The renderer could not produce the project graph") from error
    except (subprocess.SubprocessError, OSError, ExecutableNotFound) as error:
        raise RuntimeError("The renderer could not produce the project graph") from error

    if is_aggregate:
        marker = aggregate_limit_marker(folder)
        if include_aggregate:
            marker.unlink(missing_ok=True)
        else:
            all_path.unlink(missing_ok=True)
            all_path.with_name(all_path.name + ".dot").unlink(missing_ok=True)
            marker.touch()
    return graph_url if include_aggregate else None, directory_map, func_id, traces, all_path.is_file()
