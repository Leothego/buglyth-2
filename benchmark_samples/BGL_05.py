def read_config(path):
    config_file = open(path, "r", encoding="utf-8")
    return config_file.read()