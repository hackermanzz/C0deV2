yes = {
    None: [("Routes", 0)],
    "simplezip/simpletest/test": [
        ("LevelOne.doQuery", 1),
        ("simplezip/simpletest/test", 2),
    ],
    "simplezip/simpletest/test2": [("simplezip/simpletest/test2", 3)],
}
yes["colour"] = "green"
for i in yes.keys():
    if i == "colour":
        print(yes.get(i))
