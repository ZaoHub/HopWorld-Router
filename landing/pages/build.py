"""Assemble the GitHub Pages portal from static page fragments."""

from html import escape
import json
from pathlib import Path
import shutil
import sys

SOURCE = Path(__file__).resolve().parent
DIST = SOURCE.parent / "dist"
BASE = "https://zaohub.github.io/HopWorld-Router/"
PAGES = (
    ("", "首页", "多协议网络接入与节点管理平台，部署自己的 Router 节点与订阅。", "index.html"),
    ("install/", "安装中心", "通过 GitHub Actions、Codespaces、Shell 或 Docker 部署 HopWorld-Router。", "install.html"),
    ("downloads/", "版本下载", "查阅正式版本、预发布和运行时快照，下载资产和校验文件。", "downloads.html"),
    ("docs/", "技术文档", "安装、端口、节点管理、安全与运维指南及常见问题。", "docs.html"),
    ("commands.html", "终端命令", "Linux 安装、管理与故障排查终端命令。", "commands.html"),
)


def kernel_rows():
    data = json.loads((SOURCE / "kernels.json").read_text())
    rows = []
    for kernel, protocol, port, requirements, url in data:
        rows.append(f'<tr><th scope="row"><a href="{escape(url)}">{escape(kernel)}</a></th>'
                    f'<td data-label="发布能力">{escape(protocol)}</td><td data-label="默认端口"><code>{escape(port)}</code></td>'
                    f'<td data-label="运行条件">{escape(requirements)}</td></tr>')
    return "\n".join(rows)


def navigation(root, current):
    routes = (
        ("", "首页"), ("#features", "产品功能"), ("#architecture", "技术架构"),
        ("#protocols", "协议支持"), ("downloads/", "下载"), ("docs/", "文档"),
    )
    links = []
    for route, label in routes:
        active = ' aria-current="page"' if current == route else ""
        links.append(f'<a href="{root}{route}"{active}>{label}</a>')
    return "".join(links)


def build(output):
    output.mkdir(parents=True, exist_ok=True)
    for file in ("site.css", "commands.js", "logo.png", "hopworld-router-installer.zip"):
        shutil.copyfile(DIST / file, output / file)
    for file in ("github-install.css", "github-install.js", "portal.css", "portal.js", "releases.js"):
        shutil.copyfile(SOURCE / file, output / file)
    shutil.copytree(SOURCE / "screenshots", output / "screenshots", dirs_exist_ok=True)
    layout = (SOURCE / "layout.html").read_text()
    for route, title, description, source in PAGES:
        root = "../" if route.endswith("/") else "./"
        scripts = []
        if route == "commands.html":
            raw = (DIST / source).read_text()
            content = raw.split('<main class="shell catalog">', 1)[1].split("</main>", 1)[0]
            content = '<div class="shell catalog">' + content + "</div>"
            scripts.append("commands.js")
        else:
            content = (SOURCE / source).read_text()
        if not route:
            content = content.replace("{{kernels}}", kernel_rows())
        if route == "install/":
            scripts.append("github-install.js")
        if route in ("", "downloads/"):
            scripts.append("releases.js")
        page = layout
        fields = {
            "root": root, "route": route, "title": title, "description": description,
            "navigation": navigation(root, route), "content": content,
            "scripts": "\n  ".join(f'<script src="{root}{script}" defer></script>' for script in scripts),
        }
        for key, value in fields.items():
            page = page.replace("{{" + key + "}}", value)
        destination = output / (route + "index.html" if not route or route.endswith("/") else route)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(page)
    urls = "\n".join(f"<url><loc>{BASE}{route}</loc></url>" for route, *_ in PAGES)
    (output / "sitemap.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' + urls + '\n</urlset>\n')


if __name__ == "__main__":
    build(Path(sys.argv[1]))
