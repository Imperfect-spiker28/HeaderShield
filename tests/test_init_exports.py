import importlib


def test_init_has_version() -> None:
    if 'headershield':
        mod = importlib.import_module('headershield')
        assert hasattr(mod, '__version__')
