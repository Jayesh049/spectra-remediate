import yaml

def test_load():
    assert yaml.load('a: 1') == {'a': 1}
