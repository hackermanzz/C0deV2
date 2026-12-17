from zipfile import ZipFile
import os
import json
import re
from urllib.parse import unquote


fastRoute_test = """
Finding entry points
Branch analysis from position: 0
2 jumps found. (Code = 44) Position 1 = 21, Position 2 = 28
Branch analysis from position: 21
2 jumps found. (Code = 44) Position 1 = 24, Position 2 = 33
Branch analysis from position: 24
2 jumps found. (Code = 44) Position 1 = 27, Position 2 = 38
Branch analysis from position: 27
1 jumps found. (Code = 42) Position 1 = 55
Branch analysis from position: 55
1 jumps found. (Code = 62) Position 1 = -2
Branch analysis from position: 38
1 jumps found. (Code = 42) Position 1 = 55
Branch analysis from position: 55
Branch analysis from position: 33
1 jumps found. (Code = 42) Position 1 = 55
Branch analysis from position: 55
Branch analysis from position: 28
1 jumps found. (Code = 42) Position 1 = 55
Branch analysis from position: 55
filename:       /in/6tJm7
function name:  (null)
number of ops:  57
compiled vars:  !0 = $dispatcher, !1 = $httpMethod, !2 = $uri, !3 = $routeInfo, !4 = $controllerClass, !5 = $method, !6 = $controller
line      #* E I O op                           fetch          ext  return  operands
-------------------------------------------------------------------------------------
    4     0  E >   INCLUDE_OR_EVAL                                          'vendor%2Fautoload.php', REQUIRE
    9     1        INIT_FCALL_BY_NAME                                       'FastRoute%5CsimpleDispatcher'
          2        DECLARE_LAMBDA_FUNCTION                                  '%00%7Bclosure%7D%2Fin%2F6tJm7%3A9%240'
   13     3        SEND_VAL_EX                                              ~8
          4        DO_FCALL                                      0  $9      
    9     5        ASSIGN                                                   !0, $9
   16     6        FETCH_R                      global              ~11     '_SERVER'
          7        FETCH_DIM_R                                      ~12     ~11, 'REQUEST_METHOD'
          8        ASSIGN                                                   !1, ~12
   17     9        FETCH_R                      global              ~14     '_SERVER'
         10        FETCH_DIM_R                                      ~15     ~14, 'REQUEST_URI'
         11        ASSIGN                                                   !2, ~15
   20    12        INIT_METHOD_CALL                                         !0, 'dispatch'
         13        SEND_VAR_EX                                              !1
         14        SEND_VAR_EX                                              !2
         15        DO_FCALL                                      0  $17     
         16        ASSIGN                                                   !3, $17
   23    17        FETCH_DIM_R                                      ~19     !3, 0
   24    18        FETCH_CLASS_CONSTANT                             ~21     'FastRoute%5CDispatcher', 'NOT_FOUND'
         19        CASE                                                     ~19, ~21
         20      > JMPNZ                                                    ~20, ->28
   28    21    >   FETCH_CLASS_CONSTANT                             ~22     'FastRoute%5CDispatcher', 'METHOD_NOT_ALLOWED'
         22        CASE                                                     ~19, ~22
         23      > JMPNZ                                                    ~20, ->33
   32    24    >   FETCH_CLASS_CONSTANT                             ~23     'FastRoute%5CDispatcher', 'FOUND'
         25        CASE                                                     ~19, ~23
         26      > JMPNZ                                                    ~20, ->38
         27    > > JMP                                                      ->55
   25    28    >   INIT_FCALL                                               'http_response_code'
         29        SEND_VAL                                                 404
         30        DO_ICALL                                                 
   26    31        ECHO                                                     '404+Not+Found'
   27    32      > JMP                                                      ->55
   29    33    >   INIT_FCALL                                               'http_response_code'
         34        SEND_VAL                                                 405
         35        DO_ICALL                                                 
   30    36        ECHO                                                     '405+Method+Not+Allowed'
   31    37      > JMP                                                      ->55
   33    38    >   INIT_FCALL                                               'explode'
         39        SEND_VAL                                                 '%40'
         40        FETCH_DIM_R                                      ~26     !3, 1
         41        SEND_VAL                                                 ~26
         42        DO_ICALL                                         $27     
         43        FETCH_LIST_R                                     $28     $27, 0
         44        ASSIGN                                                   !4, $28
         45        FETCH_LIST_R                                     $30     $27, 1
         46        ASSIGN                                                   !5, $30
         47        FREE                                                     $27
   34    48        FETCH_CLASS                                   0  $32     !4
         49        NEW                                              $33     $32
         50        DO_FCALL                                      0          
         51        ASSIGN                                                   !6, $33
   35    52        INIT_METHOD_CALL                                         !6, !5
         53        DO_FCALL                                      0          
   36    54      > JMP                                                      ->55
         55    >   FREE                                                     ~19
   37    56      > RETURN                                                   1

Function %00%7Bclosure%7D%2Fin%2F6tJm7%3A9%240:
Finding entry points
Branch analysis from position: 0
1 jumps found. (Code = 62) Position 1 = -2
filename:       /in/6tJm7
function name:  {closure}
number of ops:  12
compiled vars:  !0 = $r
line      #* E I O op                           fetch          ext  return  operands
-------------------------------------------------------------------------------------
    9     0  E >   RECV                                             !0      
   10     1        INIT_METHOD_CALL                                         !0, 'addRoute'
          2        SEND_VAL_EX                                              'GET'
          3        SEND_VAL_EX                                              '%2F'
          4        SEND_VAL_EX                                              'HomeController%40index'
          5        DO_FCALL                                      0          
   11     6        INIT_METHOD_CALL                                         !0, 'addRoute'
          7        SEND_VAL_EX                                              'GET'
          8        SEND_VAL_EX                                              '%2Ftasks'
          9        SEND_VAL_EX                                              'TaskController%40index'
         10        DO_FCALL                                      0          
   13    11      > RETURN                                                   null

End of function %00%7Bclosure%7D%2Fin%2F6tJm7%3A9%240
"""

code_ignitor_test = """
Finding entry points
Branch analysis from position: 0
2 jumps found. (Code = 47) Position 1 = 2, Position 2 = 4
Branch analysis from position: 2
1 jumps found. (Code = 79) Position 1 = -2
Branch analysis from position: 4
1 jumps found. (Code = 62) Position 1 = -2
filename:       /in/NL5de
function name:  (null)
number of ops:  21
compiled vars:  !0 = $route
line      #* E I O op                           fetch          ext  return  operands
-------------------------------------------------------------------------------------
    2     0  E >   DEFINED                                          ~1      'BASEPATH'
          1      > JMPNZ_EX                                         ~1      ~1, ->4
          2    > > EXIT                                                     'No+direct+script+access+allowed'
          3*       BOOL                                             ~1      <true>
    5     4    >   ASSIGN_DIM                                               !0, 'default_controller'
          5        OP_DATA                                                  'welcome'
    6     6        ASSIGN_DIM                                               !0, '404_override'
          7        OP_DATA                                                  ''
    7     8        ASSIGN_DIM                                               !0, 'translate_uri_dashes'
          9        OP_DATA                                                  <false>
   10    10        ASSIGN_DIM                                               !0, 'about'
         11        OP_DATA                                                  'pages%2Fabout'
   11    12        ASSIGN_DIM                                               !0, 'contact'
         13        OP_DATA                                                  'pages%2Fcontact'
   12    14        ASSIGN_DIM                                               !0, 'products'
         15        OP_DATA                                                  'products%2Findex'
   13    16        ASSIGN_DIM                                               !0, 'services'
         17        OP_DATA                                                  'services%2Findex'
   14    18        ASSIGN_DIM                                               !0, 'blog%2F%28%3Anum%29'
         19        OP_DATA                                                  'blog%2Fview%2F%241'
         20      > RETURN                                                   1
         """

slim_test = """
Finding entry points
Branch analysis from position: 0
1 jumps found. (Code = 62) Position 1 = -2
filename:       /in/Pip09
function name:  (null)
number of ops:  17
compiled vars:  !0 = $app
line      #* E I O op                           fetch          ext  return  operands
-------------------------------------------------------------------------------------
    3     0  E >   INCLUDE_OR_EVAL                                          '%2Fin%2Fvendor%2Fautoload.php', REQUIRE
    7     1        INIT_STATIC_METHOD_CALL                                  'Slim%5CFactory%5CAppFactory', 'create'
          2        DO_FCALL                                      0  $2      
          3        ASSIGN                                                   !0, $2
   10     4        INIT_METHOD_CALL                                         !0, 'get'
          5        SEND_VAL_EX                                              '%2F'
          6        DECLARE_LAMBDA_FUNCTION                                  '%00%7Bclosure%7D%2Fin%2FPip09%3A10%240'
   13     7        SEND_VAL_EX                                              ~4
          8        DO_FCALL                                      0          
   16     9        INIT_METHOD_CALL                                         !0, 'get'
         10        SEND_VAL_EX                                              '%2Fabout'
         11        DECLARE_LAMBDA_FUNCTION                                  '%00%7Bclosure%7D%2Fin%2FPip09%3A16%241'
   19    12        SEND_VAL_EX                                              ~6
         13        DO_FCALL                                      0          
   22    14        INIT_METHOD_CALL                                         !0, 'run'
         15        DO_FCALL                                      0          
         16      > RETURN                                                   1

Function %00%7Bclosure%7D%2Fin%2FPip09%3A10%240:
Finding entry points
Branch analysis from position: 0
1 jumps found. (Code = 62) Position 1 = -2
filename:       /in/Pip09
function name:  {closure}
number of ops:  10
compiled vars:  !0 = $request, !1 = $response, !2 = $args
line      #* E I O op                           fetch          ext  return  operands
-------------------------------------------------------------------------------------
   10     0  E >   RECV                                             !0      
          1        RECV                                             !1      
          2        RECV                                             !2      
   11     3        INIT_METHOD_CALL                                         !1, 'getBody'
          4        DO_FCALL                                      0  $3      
          5        INIT_METHOD_CALL                                         $3, 'write'
          6        SEND_VAL_EX                                              'Hello%2C+this+is+the+home+page%21'
          7        DO_FCALL                                      0          
   12     8      > RETURN                                                   !1
   13     9*     > RETURN                                                   null

End of function %00%7Bclosure%7D%2Fin%2FPip09%3A10%240

Function %00%7Bclosure%7D%2Fin%2FPip09%3A16%241:
Finding entry points
Branch analysis from position: 0
1 jumps found. (Code = 62) Position 1 = -2
filename:       /in/Pip09
function name:  {closure}
number of ops:  10
compiled vars:  !0 = $request, !1 = $response, !2 = $args
line      #* E I O op                           fetch          ext  return  operands
-------------------------------------------------------------------------------------
   16     0  E >   RECV                                             !0      
          1        RECV                                             !1      
          2        RECV                                             !2      
   17     3        INIT_METHOD_CALL                                         !1, 'getBody'
          4        DO_FCALL                                      0  $3      
          5        INIT_METHOD_CALL                                         $3, 'write'
          6        SEND_VAL_EX                                              'This+is+the+about+page%21'
          7        DO_FCALL                                      0          
   18     8      > RETURN                                                   !1
   19     9*     > RETURN                                                   null

End of function %00%7Bclosure%7D%2Fin%2FPip09%3A16%24
"""


def slim(data):
    J_data = {"Routes": []}
    lines = data.split("\n")
    pattern = r"(\![0-9]+) = \$app"
    compiled_pattern = re.compile(pattern)
    match = re.search(compiled_pattern, data)

    if match:
        route_define = match.group(1)
    else:
        print("$app was not defined")
        exit(1)

    for line in range(len(lines)):
        if len(lines[line]) > 0:
            if (
                ("INIT_METHOD_CALL" in lines[line])
                and ("SEND_VAL_EX" in lines[line + 1])
                and (str(route_define) in lines[line])
            ):
                line_number = lines[line].split()[0]
                method = lines[line].split(",")[1].strip().replace("'", "")
                route = lines[line + 1].split("SEND_VAL_EX")[1].strip().replace("'", "")
                J_data["Routes"].append(
                    {
                        "Line": line_number,
                        "Method": unquote(method),
                        "Route": unquote(route),
                    }
                )
    #     json_data = json.dumps(J_data, indent=2)
    return J_data


def laravel(filename):
    J_data = {"Routes": []}
    with open(filename, "r") as f:
        content = f.read()
    lines = content.split("\n")
    for line in range(len(lines)):
        if ("INIT_STATIC_METHOD_CALL" in lines[line]) and ("Route" in lines[line]):
            line_number = lines[line].split()[0]
            if "SEND_VAL_EX" in lines[line + 1]:
                route = lines[line + 1].split("SEND_VAL_EX")[1].strip().replace("'", "")
            else:
                route = ""
            method = lines[line].split(",")[1].strip().replace("'", "")
            J_data["Routes"].append(
                {
                    "Line": line_number,
                    "Method": unquote(method),
                    "Route": unquote(route),
                }
            )
    #     json_data = json.dumps(J_data, indent=2)
    return J_data


def FastRoute(data):
    J_data = {"Routes": []}
    lines = data.split("\n")
    for line in range(len(lines)):
        if ("INIT_METHOD_CALL" in lines[line]) and ("addRoute" in lines[line]):
            line_number = lines[line].split()[0]
            method = lines[line + 1].split("SEND_VAL_EX")[1].strip().replace("'", "")
            route = lines[line + 2].split("SEND_VAL_EX")[1].strip().replace("'", "")
            J_data["Routes"].append(
                {
                    "Line": line_number,
                    "Method": unquote(method),
                    "Route": unquote(route),
                }
            )
    #     json_data = json.dumps(J_data, indent=2)
    return J_data


def code_igniter(data):
    # default_controller
    # 404_override
    # translate_uri_dashes
    # ^ the above 3 are reversed for code_ignitor, not sure to include or not
    J_data = {"Routes": []}
    lines = data.split("\n")
    pattern = r"(\![0-9]+) = \$route"
    compiled_pattern = re.compile(pattern)
    match = re.search(compiled_pattern, data)
    if match:
        route_define = match.group(1)
    else:
        print("$route was not defined")
        exit(1)
    for line in range(len(lines)):
        if "ASSIGN_DIM" in lines[line] and str(route_define) in lines[line]:
            line_number = lines[line].split()[0]
            route = lines[line].split(",")[1].strip().replace("'", "")
            method = "Undefined"
            # Apparantly they do not define what methods are allowed on the API side, they define further infront
            # """
            #    class Form_controller extends CI_Controller {
            #        public function process_form() {
            #            if ($_SERVER['REQUEST_METHOD'] === 'POST') {
            #                $data['message'] = 'Form submitted successfully!';
            #            } else {
            #                $data['message'] = 'Please submit the form.';
            #            }
            #            $this->load->view('form_view', $data);
            #        }
            #    }
            # """

            J_data["Routes"].append(
                {
                    "Line": line_number,
                    "Method": unquote(method),
                    "Route": unquote(route),
                }
            )
    #     json_data = json.dumps(J_data, indent=2)
    return J_data
