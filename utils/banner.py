"""The startup banner. Kept in its own file so it's trivial to re-skin."""
from version import __version__
_ART = r"""
 __  __ _____ _   _ _   _
|  \/  | ____| \ | | | | |
| |\/| |  _| |  \| | | | |
| |  | | |___| |\  | |_| |
|_|  |_|_____|_| \_|\___/
    """
def print_banner() -> None:
    print((_ART))
    print(f" MENU-TOOLKIT / Menu Management Tool  v{__version__} \n")    

