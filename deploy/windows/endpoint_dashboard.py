"""Launch with trusted machine-wide Python -I -B; no elevation requested."""
from pathlib import Path
import sys

if __name__=='__main__':
    sys.path.insert(0,str(Path(__file__).resolve().parent/'packages'))
    from bastion.windows_endpoint_gui import main
    raise SystemExit(main())
