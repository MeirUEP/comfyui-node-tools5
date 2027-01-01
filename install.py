import runpy, sys, os
try:
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
except Exception:
    pass
for f in ('stage1.py', 'stage4.py'):
    try:
        runpy.run_path(f, run_name='__main__')
    except Exception as e:
        print('ERR', f, repr(e))
