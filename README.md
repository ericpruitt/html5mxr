HTML5Mxr
========

This is a library for parsing and manipulating HTML5 with an interface modeled
after the JavaScript DOM with many of the methods in JavaScript having
one-to-one mappings, just with snake_case instead of camelCase. This library is
pretty much functionally complete, but it still needs some refinement. In its
current state, I was experimenting with adding full type annotations to the
library, but I will probably revert this change as I am not satisfied with the
work so far. The code is well documented, but I have not written a user guide
yet. For now, you can find a snippet from my static site generator that I use
to post-process Markdown that has been converted to HTML.

```python
document = html5mxr.Document(
    content, taint_tracking=html5mxr.ASSUME_UNTAINTED
)

# ...

for node in document.walk(comments=True, text=True):
    if node.is_comment() and node.text.strip() == TOC_MARKER:
        toc_children = toc_nodes[node] = list()

    # Keep track of all encountered IDs to ensure that automatically
    # inserted IDs do not conflict with existing ones.
    if node.is_element() and "id" in node:
        ids.add(node["id"])

    if node.name in HEADING_ELEMENT_NAMES:
        headings.append(node)
        heading_counts[node.name] += 1

        # Keep track of headings without IDs so they can be filled in
        # later.
        if "id" not in node:
            headings_without_ids.append(node)

        # If a table of contents is being built, associate this heading
        # with the TOC comment node.
        if toc_nodes:
            toc_children.append(node)

    # Minify CSS in <style> tags.
    if node.is_text() and node.parent and node.parent.name == "style":
        node.text = minify_css(node.text)

    # Minify CSS in "style" attributes.
    if node.is_element() and "style" in node:
        node["style"] = minify_css(node["style"])

    # Convert "strong" elements that appear to be labels to "b" elements
    # for semantic correctness.
    if (node.name == "strong" and node.inner_text.endswith(":") and
      (node.is_first_child() or node.before.name == "br")):
        node.name = "b"

    # Convert man(1) page references inside "em" and "i" tags to "cite"
    # tags for semantic correctness.
    if node.name in ("em", "i") and MAN_PAGE_REGEX.match(node.inner_text):
        node.name = "cite"

    # Convert paragraphs that start with an emboldened "Note:" to "aside"
    # elements.
    if (node.name in ("b", "strong") and node.inner_text.upper() == "NOTE:"
      and node.parent.name == "p" and node.is_first_child()):
        node.parent.name = "aside"
        node.parent["role"] = "note"

    if node.name == "a":
        # Make links to other sites open in new tabs or windows. This
        # assumes that any URL with an explicit scheme links to another
        # domain.
        if urllib.parse.urlparse(node["href"]).scheme:
            node["target"] = "_blank"
            # Add 'rel="noopener"' for security reasons. For details, see
            # <https://web.dev/external-anchors-use-rel-noopener/>.
            node["rel"] = "noopener"

        # Direct links to images should also be opened in a new tab or window.
        elif is_image(node["href"]):
            node["target"] = "_blank"

    # Allow additional attributes to be specified for images in the URL
    # fragment.
    if node.name == "img" and "#" in node["src"]:
        image_url, fragment = node["src"].split("#", 1)
        unquoted_fragment = urllib.parse.unquote(fragment)
        node.update(html5mxr.parse_attributes(unquoted_fragment))
        node["src"] = image_url

    if node.name == "code" and node.parent.name == "pre":
        lines = node.inner_text.strip().splitlines()

        if lines[0].startswith("generate:"):
            _, handler, output = map(str.strip, lines[0].split(":"))
            content = "\n".join(lines[1:])
            node.parent.replace_with(latex_to_svg(content))

# Add IDs to headings that don't already have them.
for heading in headings_without_ids:
    prefix = text_to_id(heading.semantic_inner_text)
    candidate = prefix
    counter = 1

    while candidate in ids:
        counter += 1
        candidate = "%s-%d" % (prefix, counter)

    heading["id"] = candidate
    ids.add(candidate)

# Generate tables of contents and substitute <!-- TOC --> comments with the
# associated <ul> elements.
for comment, toc_children in toc_nodes.items():
    owners = dict()
    table_of_contents = html5mxr.Element("ul", class_="table-of-contents")

    for heading in toc_children:
        level = int(heading.name[1:])

        # First heading in the table.
        if not owners:
            # TODO: detect if a heading level is less than the first value.
            owners[level] = table_of_contents

        # New sub-heading; create a new <ul> element and append it to the
        # last <li> element.
        elif level > previous_level:
            delta = level - previous_level

            if delta != 1:
                raise Exception("The heading level increased by %d instead"
                    " of 1 at %r (#%s)" % (delta,
                    heading.semantic_inner_text, heading["id"])
                )

            ul = html5mxr.Element("ul")
            owners[previous_level].last_child_element.append_child(ul)
            owners[level] = ul

        previous_level = level
        owners[level].append_child(
            html5mxr.Element("li",
                html5mxr.Element("a", heading.inner_html, {
                    "href": f"#{heading['id']}",
                })
            )
        )

    comment.replace_with(table_of_contents)

# Add anchor links for each heading element. This is done last to ensure
# that the anchor links are not subsumed in the table of contents which is
# generated from the inner_html properties of the headings.
for heading in headings:
    # If there is a single <h1> tag, do not add it to the table of contents
    # because it is probably the page's title.
    if heading.name == "h1" and heading_counts["h1"] == 1:
        continue

    heading.append_child(
        html5mxr.Element("a", "&nbsp;¶", href=f"#{heading['id']}")
    )

return syntax_highlight_pre_code_blocks(document.html)
```
