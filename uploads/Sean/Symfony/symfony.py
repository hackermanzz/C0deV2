import re

filepath = "uploads/Sean/Symfony/routes.yml.dist"


def det_filename(filename):
    if filename.endswith("dist") or filename.endswith("yml"):
        routes = yml_get_routes(filename)
        return routes
    elif filename.endswith("php"):
        routes = php_get_routes(filename)
        return routes


def yml_get_routes(filename):
    routes = []
    path_regex = r"path:\s*(\/.*)"
    method_regex = r"methods:\s*(.*)"
    c_path_regex = re.compile(path_regex)
    c_method_regex = re.compile(method_regex)
    with open(filename, "r") as f:
        for line in f:
            line_split = line.split()
            if len(line_split) > 0:
                if line_split[0] != "#":
                    if "path:" in line:
                        match = re.search(c_path_regex, line)
                        if match:
                            routes.append(match.group(1))
                    if "methods:" in line:
                        match = re.search(c_method_regex, line)
                        if match:
                            routes.append(match.group(1))

    return routes


def php_get_routes():
    return None


print(det_filename(filepath))
