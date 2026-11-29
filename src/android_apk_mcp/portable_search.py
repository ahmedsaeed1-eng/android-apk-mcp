"""Build the local browser's bounded index over generated article locations."""

from __future__ import annotations

import json

from .portable_limits import view_factor

MAX_SEARCH_BYTES = 16 * 1024**2
MAX_SEARCH_ROWS = 100_000

# The dedicated search page permits this exact script by content hash.
# The APK-controlled labels are a separate inert data block, never JavaScript.
SEARCH_SCRIPT = """
"use strict";
const rows = JSON.parse(document.querySelector("#search-data").content.textContent);
const query = document.querySelector("#query");
const kind = document.querySelector("#kind");
const status = document.querySelector("#status");
const list = document.querySelector("#results");
for (const name of [...new Set(rows.map(row => row[1]))].sort()) {
    kind.add(new Option(name, name));
}
function search() {
    const terms = query.value.trim().toLowerCase().split(/\\s+/).filter(Boolean);
    list.replaceChildren();
    if (!terms.length && !kind.value) {
        status.textContent = "Enter a name or select a kind.";
        return;
    }
    const matches = document.createDocumentFragment();
    let count = 0;
    for (const [name, type, origin, section, page, article] of rows) {
        if (kind.value && type !== kind.value) continue;
        const label = (name + " " + type + " " + origin).toLowerCase();
        if (!terms.every(term => label.includes(term))) continue;
        count++;
        if (count > 100) continue;
        const item = document.createElement("li");
        const link = document.createElement("a");
        link.href = "browser/section-" + section + "-" + page + ".html#row-" + article;
        link.textContent = name;
        const detail = document.createElement("small");
        detail.textContent = " · " + type + " · " + origin;
        item.append(link, detail);
        matches.append(item);
    }
    list.append(matches);
    status.textContent = count + (count === 1 ? " match" : " matches")
        + (count > 100 ? ". Showing the first 100. Narrow your search to see more." : ".");
}
let timer;
query.addEventListener("input", () => {
    clearTimeout(timer);
    timer = setTimeout(search, 100);
});
kind.addEventListener("change", search);
search();
"""


class SearchIndex:
    def __init__(self, *, profile: str = "standard"):
        scale = view_factor(profile)
        self.max_rows = MAX_SEARCH_ROWS * scale
        self.max_bytes = MAX_SEARCH_BYTES * scale
        self.records: list[str] = []
        self.bytes = 2  # JSON array brackets
        self.omitted = 0

    def add(self, name: str, kind: str, origin: str, location: tuple[int, int, int]) -> None:
        if len(self.records) >= self.max_rows:
            self.omitted += 1
            return
        record = json.dumps(
            [name, kind, origin, *location], ensure_ascii=True, separators=(",", ":")
        )
        # ASCII JSON escapes keep markup and character references out of the HTML parser.
        record = record.replace("&", r"\u0026").replace("<", r"\u003c").replace(">", r"\u003e")
        size = len(record) + bool(self.records)
        if self.bytes + size > self.max_bytes:
            self.omitted += 1
            return
        self.records.append(record)
        self.bytes += size

    def body(self) -> str:
        coverage = f"{len(self.records):,} items indexed."
        if self.omitted:
            coverage += f" {self.omitted:,} items omitted by search limits. Browse them in the project index."
        return (
            '<nav><a href="index.html">Project index</a></nav><h1>Search project</h1>'
            f'<p class="meta">{coverage}</p><div class="filters">'
            '<label for="query">Name or APK path<input id="query" type="search" maxlength="200" '
            'placeholder="e.g. MainActivity" autofocus></label>'
            '<label for="kind">Kind<select id="kind"><option value="">All kinds</option>'
            '</select></label></div><p id="status" role="status"></p><ol id="results"></ol>'
            "<noscript>Enable JavaScript for search, or browse the project index.</noscript>"
            '<template id="search-data">[' + ",".join(self.records) + "]</template>"
        )
