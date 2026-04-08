import json
import os
import importlib.util
import sys


def load_and_run(path):
    spec = importlib.util.spec_from_file_location('test_hack', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    if hasattr(mod, 'run_test'):
        return mod.run_test()
    elif hasattr(mod, 'main'):
        return mod.main()
    else:
        raise RuntimeError('No run_test or main entrypoint in test module')


if __name__ == '__main__':
    base = os.path.dirname(__file__)
    test_path = os.path.join(base, 'tests', 'test_hack.py')
    try:
        result = load_and_run(test_path)
        print(json.dumps({'status': 'ok', 'result': result}, indent=2))
    except Exception as e:
        print(json.dumps({'status': 'error', 'error': str(e)}))
        sys.exit(1)
