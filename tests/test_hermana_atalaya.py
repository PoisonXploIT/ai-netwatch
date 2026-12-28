"""El enlace a Atalaya, la herramienta hermana (estatico, sin navegador)."""
import re
from pathlib import Path
from unittest import TestCase

ROOT = Path(__file__).resolve().parent.parent
HTML = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
CSS = (ROOT / "static" / "styles.css").read_text(encoding="utf-8")


class HermanaTest(TestCase):
    def test_link_to_atalaya_in_header(self):
        cabecera = HTML[HTML.index("<header>"):HTML.index("</header>")]
        a = re.search(r"<a [^>]*>Atalaya</a>", cabecera).group(0)
        for trozo in ('class="hermana"', 'href="http://127.0.0.1:8780/"', 'target="_blank"', 'rel="noopener"', "title="):
            self.assertIn(trozo, a)
        self.assertLess(cabecera.index(a), cabecera.index('id="btn-monitor"'))
        self.assertIn("a.hermana {", CSS)
        self.assertIn("a.hermana:hover", CSS)
