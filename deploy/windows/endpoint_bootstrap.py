"""Administrator-staged SCM launcher; no search of user Python paths."""
from pathlib import Path
import sys

if __name__=='__main__':
    sys.path.insert(0,str(Path(__file__).resolve().parent/'packages'))
    from bastion.windows_endpoint_cli import main
    raise SystemExit(main())
