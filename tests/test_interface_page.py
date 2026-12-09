import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CSS = ROOT / "arpvpn" / "web" / "static" / "css"
TEMPLATES = ROOT / "arpvpn" / "web" / "templates" / "web"


def focus_rules(source):
    return [body for selectors, body in re.findall(r"([^{}]+)\{([^{}]*)\}", source)
            if ".form-control:focus" in selectors and "auth-card" not in selectors]


def test_focused_fields_keep_the_theme_colors():
    # Bootstrap paints a focused field white with dark text; the theme sheet
    # loaded after it has to set the field colors on focus too (#5294).
    for name in ("theme-overrides.css", "styles.css"):
        source = (CSS / name).read_text(encoding="utf-8")
        themed = [body for body in focus_rules(source) if "var(--theme-input-bg)" in body]
        assert themed, f"{name} has no themed focus rule"
        assert "color: var(--theme-input-text)" in themed[-1]
    overrides = (CSS / "theme-overrides.css").read_text(encoding="utf-8")
    assert "text-shadow: 0 0 0 var(--theme-input-text)" in overrides


def test_both_interface_pages_have_route_rows_and_keep_the_plain_fields():
    for name in ("wireguard-add-iface.html", "wireguard-iface.html"):
        source = (TEMPLATES / name).read_text(encoding="utf-8")
        assert 'id="localRouteRows"' in source and 'id="addLocalRoute"' in source
        assert "Add route" in source
        # The server still reads these, and they are the fallback without JavaScript.
        assert "form.local_route_gateway(" in source and "form.local_routes(" in source
        assert 'id="localRoutesRaw"' in source


def test_route_rows_never_build_markup_from_saved_text():
    source = (ROOT / "arpvpn/web/static/js/modules/wireguard-iface.mjs").read_text(encoding="utf-8")
    block = source[source.index("// Route rows."):]
    assert "innerHTML" not in block and ".html(" not in block
    assert "input.value = value" in block
