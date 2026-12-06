"""Deterministic zero-dependency static HTML blog, RSS 2.0 & sitemap.xml builder.

Reads Markdown files with YAML-style frontmatter from `site/blog/posts/*.md`
and generates:
- `site/blog/<slug>/index.html`
- `site/blog/index.html`
- `site/blog/rss.xml`
- `site/sitemap.xml`
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

BASE_URL = "https://purgeproof.timor-dataworks.com"
_INLINE_CODE_RE = re.compile(r"`([^`]+)`")
_BOLD_RE = re.compile(r"\*\*([^*]+)\*\*")
_LINK_RE = re.compile(r"\[([^\]]+)\]\((https?://[^)]+|/[^)]+)\)")


@dataclass(frozen=True)
class BlogPost:
    slug: str
    title: str
    description: str
    publish_date: str
    tags: tuple[str, ...]
    body_md: str

    @property
    def canonical_url(self) -> str:
        return f"{BASE_URL}/blog/{self.slug}/"


def parse_frontmatter(raw_text: str) -> tuple[dict[str, str], str]:
    """Parse simple `---` key: value frontmatter without external YAML dependencies."""
    lines = raw_text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, raw_text

    meta: dict[str, str] = {}
    end_idx = 0
    for idx, line in enumerate(lines[1:], start=1):
        if line.strip() == "---":
            end_idx = idx + 1
            break
        if ":" not in line:
            continue
        key, val = line.split(":", maxsplit=1)
        meta[key.strip()] = val.strip().strip('"').strip("'")

    return meta, "\n".join(lines[end_idx:]).strip()


def _format_inline(text: str) -> str:
    escaped = html.escape(text)
    escaped = _INLINE_CODE_RE.sub(r"<code>\1</code>", escaped)
    escaped = _BOLD_RE.sub(r"<strong>\1</strong>", escaped)
    return _LINK_RE.sub(r'<a href="\2" target="_blank" rel="noopener">\1</a>', escaped)


def _flush_list(items: list[str], out: list[str]) -> None:
    if not items:
        return
    out.append("<ul>")
    out.extend(f"  <li>{_format_inline(item)}</li>" for item in items)
    out.append("</ul>")
    items.clear()


def _markdown_to_html(body_md: str) -> str:
    """Convert standard technical Markdown (headings, fences, lists, paragraphs) to HTML."""
    out: list[str] = []
    list_items: list[str] = []
    in_code = False
    code_lines: list[str] = []

    for line in body_md.splitlines():
        if line.startswith("```"):
            _flush_list(list_items, out)
            if in_code:
                out.append(f"<pre><code>{html.escape(chr(10).join(code_lines))}</code></pre>")
                code_lines.clear()
                in_code = False
            else:
                in_code = True
            continue

        if in_code:
            code_lines.append(line)
            continue

        stripped = line.strip()
        if not stripped:
            _flush_list(list_items, out)
            continue

        if stripped.startswith("- "):
            list_items.append(stripped[2:].strip())
            continue

        _flush_list(list_items, out)
        if stripped.startswith("### "):
            out.append(f"<h3>{_format_inline(stripped[4:])}</h3>")
        elif stripped.startswith("## "):
            out.append(f"<h2>{_format_inline(stripped[3:])}</h2>")
        elif stripped.startswith("# "):
            out.append(f"<h1>{_format_inline(stripped[2:])}</h1>")
        else:
            out.append(f"<p>{_format_inline(stripped)}</p>")

    _flush_list(list_items, out)
    return "\n".join(out)


def _render_shell(title: str, description: str, canonical: str, main_html: str) -> str:
    esc_title = html.escape(title)
    esc_desc = html.escape(description)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>{esc_title} — PurgeProof</title>
  <meta name="description" content="{esc_desc}">
  <link rel="canonical" href="{canonical}">
  <link
    rel="alternate"
    type="application/rss+xml"
    title="PurgeProof Blog"
    href="{BASE_URL}/blog/rss.xml"
  >
  <link rel="stylesheet" href="/styles.css">
</head>
<body>
  <header>
    <nav class="container">
      <a class="brand" href="/"><span class="brand-mark">PP</span><span>PurgeProof</span></a>
      <div class="nav-links">
        <a href="/">Home</a>
        <a href="/blog/">Blog</a>
        <a
          href="https://github.com/timor-dataworks/purgeproof"
          target="_blank"
          rel="noopener"
        >GitHub</a>
        <a href="mailto:timor@timor-dataworks.com?subject=PurgeProof">Contact</a>
      </div>
    </nav>
  </header>
  <main class="blog-article">
{main_html}
  </main>
  <footer>
    <div class="container footer-row">
      <div>© 2026 Timor Ossevorth Dataworks · Apache 2.0 · Zero cookies.</div>
      <div class="nav-links">
        <a href="/blog/rss.xml">RSS</a>
        <a href="/impressum.html">Impressum</a>
        <a href="/datenschutz.html">Privacy Policy</a>
      </div>
    </div>
  </footer>
</body>
</html>
"""


def _load_posts(posts_dir: Path) -> list[BlogPost]:
    if not posts_dir.is_dir():
        return []
    posts: list[BlogPost] = []
    for md_file in sorted(posts_dir.glob("*.md")):
        meta, body = parse_frontmatter(md_file.read_text(encoding="utf-8"))
        slug = meta.get("slug") or md_file.stem
        tags = tuple(t.strip() for t in meta.get("tags", "").split(",") if t.strip())
        posts.append(
            BlogPost(
                slug=slug,
                title=meta.get("title", slug),
                description=meta.get("description", ""),
                publish_date=meta.get("publish_date", "2026-12-08"),
                tags=tags,
                body_md=body,
            )
        )
    posts.sort(key=lambda p: (p.publish_date, p.slug), reverse=True)
    return posts


def _build_rss(posts: list[BlogPost]) -> str:
    items: list[str] = []
    for p in posts:
        dt = datetime.strptime(p.publish_date, "%Y-%m-%d").strftime("%a, %d %b %Y 08:30:00 +0100")
        items.append(
            "    <item>\n"
            f"      <title>{html.escape(p.title)}</title>\n"
            f"      <link>{p.canonical_url}</link>\n"
            f"      <guid>{p.canonical_url}</guid>\n"
            f"      <pubDate>{dt}</pubDate>\n"
            f"      <description>{html.escape(p.description)}</description>\n"
            "    </item>"
        )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<rss version="2.0">\n'
        "  <channel>\n"
        "    <title>PurgeProof Engineering Blog</title>\n"
        f"    <link>{BASE_URL}/blog/</link>\n"
        "    <description>"
        "GDPR Art. 17 physical erasure engineering on Iceberg, Delta &amp; Parquet."
        "</description>\n" + "\n".join(items) + "\n  </channel>\n</rss>\n"
    )


def _build_sitemap(posts: list[BlogPost]) -> str:
    urls = [
        f"{BASE_URL}/",
        f"{BASE_URL}/blog/",
        f"{BASE_URL}/impressum.html",
        f"{BASE_URL}/datenschutz.html",
        *(p.canonical_url for p in posts),
    ]
    entries = "\n".join(f"  <url><loc>{u}</loc></url>" for u in urls)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"{entries}\n"
        "</urlset>\n"
    )


def build_site_blog(site_dir: Path) -> int:
    """Build static blog HTML pages, index, RSS feed, and sitemap.xml under `site_dir`."""
    blog_dir = site_dir / "blog"
    posts = _load_posts(blog_dir / "posts")

    for post in posts:
        post_dir = blog_dir / post.slug
        post_dir.mkdir(parents=True, exist_ok=True)
        meta_line = f"{post.publish_date} · Timor Ossevorth · {', '.join(post.tags)}"
        cta_html = (
            '<div class="cta-box" style="margin-top:36px;">'
            "<h3>Try PurgeProof Read-Only on Your Staging Lakehouse</h3>"
            "<p>Apache 2.0 · Zero write permissions · Zero raw PII. "
            '<a href="https://github.com/timor-dataworks/purgeproof" '
            'target="_blank" rel="noopener">'
            "View on GitHub</a> or email "
            '<a href="mailto:timor@timor-dataworks.com">timor@timor-dataworks.com</a>.</p></div>'
        )
        article_html = (
            f"<h1>{html.escape(post.title)}</h1>\n"
            f'<p class="blog-meta">{html.escape(meta_line)}</p>\n'
            f"{_markdown_to_html(post.body_md)}\n"
            f"{cta_html}"
        )
        (post_dir / "index.html").write_text(
            _render_shell(post.title, post.description, post.canonical_url, article_html),
            encoding="utf-8",
        )

    cards = "\n".join(
        f'<div class="card" style="margin-bottom:16px;">'
        f'<span class="tag">{html.escape(p.publish_date)}</span>'
        f'<h3><a href="/blog/{p.slug}/">{html.escape(p.title)}</a></h3>'
        f"<p>{html.escape(p.description)}</p></div>"
        for p in posts
    )
    index_body = (
        "<h1>PurgeProof Engineering Blog</h1>\n"
        '<p class="blog-meta">'
        "Weekly deep-dives on Iceberg, Delta Lake, Parquet internals &amp; GDPR Art. 17 · "
        '<a href="/blog/rss.xml">RSS Feed</a></p>\n'
        f"{cards or '<p>Articles coming soon.</p>'}"
    )
    blog_dir.mkdir(parents=True, exist_ok=True)
    (blog_dir / "index.html").write_text(
        _render_shell(
            "Engineering Blog",
            "Weekly deep-dives on Iceberg, Delta Lake, Parquet & GDPR Art. 17 physical erasure.",
            f"{BASE_URL}/blog/",
            index_body,
        ),
        encoding="utf-8",
    )
    (blog_dir / "rss.xml").write_text(_build_rss(posts), encoding="utf-8")
    (site_dir / "sitemap.xml").write_text(_build_sitemap(posts), encoding="utf-8")
    return len(posts)


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    count = build_site_blog(repo_root / "site")
    print(f"Built {count} blog post(s), RSS feed, and sitemap.xml under site/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
