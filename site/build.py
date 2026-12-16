"""Render the existing guides into a static, searchable GitHub Pages document."""
import argparse
import re
from html import escape
from pathlib import Path
from urllib.parse import urlsplit

import mistune
from bs4 import BeautifulSoup
from pygments import highlight
from pygments.formatters import HtmlFormatter
from pygments.lexers import get_lexer_by_name

from icons import icon

HERE = Path(__file__).resolve().parent
DOCS = HERE.parent / "docs"
REPO = "https://github.com/jasperjumelet/KubePQC"
GUIDE = "operator-guide.md"
# The optional last column selects a section of the operator guide.
PAGES = {
    "overview": ("Overview", "home", "", ""),
    "get-started": ("Get started", "play", "get-started.md", ""),
    "installation": ("Install with Helm", "download", GUIDE, "Install with Helm"),
    "dashboard": ("Dashboard guide", "dashboard", GUIDE, "Read a scan"),
    "tutorial": ("Compare TLS findings", "terminal", GUIDE, "Compare TLS findings"),
    "remediation": ("Disable TLS fallback", "shield", GUIDE, "Remediate and enforce hybrid TLS"),
    "helm-values": ("Helm values", "sliders", GUIDE, "Helm values"),
    "troubleshooting": ("Troubleshooting", "help", GUIDE, "Operate and troubleshoot"),
    "platforms": ("Tool setup", "monitor", GUIDE, "Tool setup"),
    "preview": ("Dashboard preview", "dashboard", GUIDE, "Development dashboard preview"),
    "policies": ("Namespace policies", "lock", "namespace-enforcement.md", ""),
    "meshes": ("Service meshes", "mesh", "service-mesh.md", ""),
    "history": ("Scan history", "history", "storage.md", ""),
    "evidence": ("Evidence model", "layers", "evidence-model.md", ""),
}
GROUPS = {"overview": "Getting started", "remediation": "Guides", "preview": "Development reference"}
md = mistune.create_markdown(escape=True, plugins=["table"])


def slug(text):
    return re.sub(r"[^\w -]", "", text.lower()).replace(" ", "-")


def resolve(file, href):
    url = urlsplit(href)
    if url.scheme in ("https", "http"):
        return href
    path = url.path or file
    if path == "mesh-samples.json":
        return path
    if path == GUIDE and not url.fragment:
        return "#installation"
    for key, (_, _, source, section) in PAGES.items():
        if path != source:
            continue
        if not section:
            return "#" + key + ("-" + url.fragment if url.fragment else "")
        if slug(section) == url.fragment:
            return "#" + key
        part = (DOCS / source).read_text(encoding="utf-8").split(f"\n## {section}\n", 1)[1].split("\n## ", 1)[0]
        if any(slug(heading) == url.fragment for heading in re.findall(r"^### (.+)$", part, re.M)):
            return f"#{key}-{url.fragment}"
    target = (DOCS / path).resolve()
    rel = target.relative_to(DOCS.parent).as_posix()
    if not target.exists() or url.scheme or url.netloc:
        raise ValueError(f"Unexpected link {href}")
    return f"{REPO}/{'tree' if target.is_dir() else 'blob'}/main/{rel}" + (
        "#" + url.fragment if url.fragment else "")


def code_blocks(soup):
    """Preserve each command's literal text. Only adjacent shell pairs share a switch."""
    for block in soup.find_all("pre"):
        classes = block.code.get("class", ["language-text"])
        lang = classes[0].removeprefix("language-")
        block["data-lang"] = lang
        code = block.code.get_text().rstrip("\n")
        tokens = highlight(code, get_lexer_by_name(lang, stripnl=False), HtmlFormatter(nowrap=True))
        # A pre wrapper prevents the HTML parser from collapsing indentation.
        rendered = BeautifulSoup("<pre>" + tokens.rstrip("\n") + "</pre>", "html.parser")
        if rendered.get_text() != code:
            raise ValueError(f"Syntax highlighting changed a {lang} example")
        block.code.clear()
        block.code.extend(list(rendered.pre.contents))
    for block in list(soup.find_all("pre")):
        if block.parent.get("class") == ["commands"]:
            continue
        next_block = block.find_next_sibling()
        wrap = soup.new_tag("div", attrs={"class": "commands"})
        block.wrap(wrap)
        if block["data-lang"] == "bash" and next_block and next_block.get("data-lang") == "powershell":
            wrap.append(next_block.extract())


def article(key, title, source, section, group, previous, following):
    src = (DOCS / source).read_text(encoding="utf-8")
    if section:
        _, marker, src = src.partition(f"\n## {section}\n")
        if not marker:
            raise ValueError(section)
        src = src.split("\n## ", 1)[0].replace("\n### ", "\n## ")
    else:
        src = src.split("\n", 1)[1]
    soup = BeautifulSoup(md(src), "html.parser")
    for link in soup.find_all("a"):
        link["href"] = resolve(source, link["href"])
    sections = []
    for h in soup.select("h2, h3"):
        h["id"] = key + "-" + slug(h.get_text())
        if h.name == "h2":
            sections.append(f'<a href="#{h["id"]}">{escape(h.get_text())}</a>')
    for cell in soup.select("td[style], th[style]"):
        if cell.attrs.pop("style") == "text-align:right":
            cell["class"] = "numeric"
    for table in soup.find_all("table"):
        table.wrap(soup.new_tag("div", attrs={"class": "table-scroll", "tabindex": "0"}))
    for img in soup.find_all("img"):
        if not (DOCS / img["src"]).is_file():
            raise ValueError(img["src"])
        img["loading"] = "lazy"
        img["width"], img["height"] = "1800", "1257"
        link = soup.new_tag("a", href=img["src"], attrs={"class": "zoom", "aria-label": "Enlarge " + img["alt"]})
        img.wrap(link)
        link.append(BeautifulSoup("<span>" + icon("expand") + "</span>", "html.parser"))
    code_blocks(soup)
    toc = ('<nav class="toc" aria-label="On this page"><strong>On this page</strong>' +
           "".join(sections) + "</nav>") if sections else ""
    first = f'<a href="#{previous}">{icon("back")} {PAGES[previous][0]}</a>'
    last = f'<a href="#{following}">{PAGES[following][0]} {icon("arrow")}</a>'
    return f'''<article class="guide" id="{key}" data-title="{title}">
<div class="reading">
<div class="eyebrow">{icon(PAGES[key][1])} {group}</div><h1>{title}</h1>
{str(soup)}
<nav class="pager" aria-label="Previous and next">{first}{last}</nav>
</div>{toc}</article>'''


def build():
    layout = (HERE / "layout.html").read_text(encoding="utf-8")
    pages, navigation = [], []
    keys = list(PAGES)
    for i, (key, (title, symbol, source, section)) in enumerate(PAGES.items()):
        if key in GROUPS:
            group = GROUPS[key]
            navigation.append(f"<h2>{group}</h2>")
        navigation.append(f'<a href="#{key}">{icon(symbol)}{title}</a>')
        if source:
            pages.append(article(key, title, source, section, group, keys[i-1], keys[(i+1) % len(keys)]))
    fields = {"navigation": "\n".join(navigation), "articles": "\n".join(pages),
              "version": (DOCS.parent / "version.txt").read_text().strip()}
    html = re.sub(r"{{([\w-]+)}}", lambda m: fields.get(m[1]) or icon(m[1]), layout)
    doc = BeautifulSoup(html, "html.parser")
    ids = [tag["id"] for tag in doc.select("[id]")]
    if len(set(ids)) != len(ids):
        raise ValueError("Duplicate section IDs")
    for a in doc.select("a[href]"):
        if a["href"].startswith("#") and a["href"][1:] not in ids:
            raise ValueError(a["href"])
    for item in doc.select("img[src],script[src],link[href]"):
        path = item.get("src") or item["href"]
        if not (DOCS / path).is_file():
            raise ValueError(path)
    return "<!doctype html>\n<!-- Generated by site/build.py. Edit the Markdown guides or site/layout.html. -->\n" + html.split("\n", 1)[1]


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="Fail if the checked-in site is stale")
    args = parser.parse_args()
    output = DOCS / "index.html"
    result = build()
    if args.check:
        if result != output.read_text(encoding="utf-8"):
            raise SystemExit("Regenerate docs/index.html with python site/build.py")
    else:
        output.write_text(result, encoding="utf-8", newline="\n")
    print(f"Checked {len(PAGES)} documentation pages and their links.")
