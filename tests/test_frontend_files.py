import re, unittest
from pathlib import Path

from sentinelai.dashboard import STATIC_DIR, STATIC_FILES


class FrontendFiles(unittest.TestCase):
    def test_static_files_exist_and_are_whitelisted(self):
        for path, (name, _) in STATIC_FILES.items():
            self.assertTrue((Path(STATIC_DIR) / name).is_file(), path)
        names = [n for n, _ in STATIC_FILES.values()]
        for needed in ("cytoscape.min.js", "graph.js", "icons.svg", "inter-400.woff2"):
            self.assertIn(needed, names)

    def test_every_nav_link_has_a_page_and_every_icon_exists(self):
        html = (Path(STATIC_DIR) / "index.html").read_text(encoding="utf-8")
        sprite = (Path(STATIC_DIR) / "icons.svg").read_text(encoding="utf-8")
        nav = re.search(r'class="nav".*?</nav>', html, re.S).group(0)
        for target in re.findall(r'href="#(\w+)"', nav):
            self.assertIn(f'data-tab="{target}"', html)
        for icon in set(re.findall(r"icons\.svg#(i-[\w-]+)", html)):
            self.assertIn(f'id="{icon}"', sprite)
