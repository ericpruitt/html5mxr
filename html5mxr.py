#!/usr/bin/env python3
"""
The html5mxr (pronounced "HTML5 Mixer") library supports parsing and
manipulating HTML5 documents. Unlike other libraries, it is not designed to be
fault tolerant and only officially supports well-formed markup. There are many
aspects of HTML that this library does not take into account such as content
models and categories. In short, this library aims to be good enough for most
(read: the creator's) use cases. Much of the API for manipulating nodes
resembles that used for JavaScript in modern browsers.

These parts of HTML5 are explicitly unsupported:
- Tag omission; the HTML5 spec allows start tags for `<body>`, `<colgroup>`,
  `<head>` and `<tbody>`; and end tags for `<body>`, `<caption>`, `<colgroup>`,
  `<dd>`, `<dt>`, `<html>`, `<li>`, `<optgroup>`, `<option>`, `<p>`, `<rp>`,
  `<rt>`, `<tbody>`, `<td>`, `<tfoot>`, `<th>`, `<thead>` and `<tr>` to be
  omitted under certain circumstances
  (<https://html.spec.whatwg.org/multipage/syntax.html#syntax-tag-omission>);
  but this library requires that each of these tags be accompanied by a
  complement when used.
- HTML comments (`<!-- ... -->`) in `<script>`, `<style>`, `<textarea>` and
  `<title>` tags are not parsed any differently than other content in these
  tags; they will simply be treated as part of the same text node as any other
  content.
- Foreign elements.

To work around some limitations like the lack of support for tag omission, HTML
can be preprocessed by something like [HTML Tidy](http://www.html-tidy.org/).

When this library parses an HTML fragment, the original representation may be
cached. It may be possible to craft malicious input that is parsed by this
library as one construct but interpreted by browsers as another. To mitigate
this, the library has configurable support for taint tracking. HTML input that
is marked as tainted is never cached, and the HTML representation of a node
created from tainted data is generated using the library's internal data
structures. The default taint tracking strategy is dictated by the
"taint_tracking" keyword argument of the Document and Element classes while the
behavior of individual calls can be controlled using the "tainted" keyword
argument for any function that supports it. For the sake of trying to be secure
by default, the default behavior of both classes is to treat parsed HTML as
tainted which may impact performance, and the HTML generated using the
library's internal data may not be identical to the source content even if no
changes were made to the document.

Although the parser is deliberately inflexible, the library does not restrict
the use of arbitrary attributes on most tags, and the library places no
restrictions on what elements can be used inside one another although it does
ensure that only text nodes appear in raw text elements.
"""
import collections
import contextlib
import html
import itertools
import re

# NOTE: Objects not listed in "__all__" are private / implementation details.
__all__ = [
    "ASSUME_TAINTED",
    "ASSUME_UNTAINTED",
    "EXPLICIT",
    "Error",
    "ParsingError",
    "UnclosedElementError",
    "DuplicateAttributeError",
    "IncompatibleElementError",
    "MissingContainerError",
    "InvalidAttributeNameError",
    "InvalidClassNameError",
    "InvalidElementNameError",
    "InvalidHierarchyError",
    "Node",
    "Document",
    "Attributes",
    "Element",
    "DocumentType",
    "Text",
    "Comment",
    "normalize_attribute_name",
    "assert_valid_class_name",
    "normalize_element_name",
    "parse_attributes",
]

# There are distinct rules for standard and custom element names defined in
# <https://html.spec.whatwg.org/multipage/syntax.html#syntax-tag-name> and
# <https://html.spec.whatwg.org/multipage/custom-elements.html#prod-potentialcustomelementname>,
# respectively. Unicode escapes are used for combining characters for the sake
# of terminal emulators.
PCEN_CHAR = (
    "[-.0-9A-Z_a-z·À-ÖØ-öø-ͽͿ-῿\u203f\u2040⁰-↏Ⰰ-⿯、-퟿豈-﷏\ufdf0-\ufffd𐀀-󯿿]"
)
ELEMENT_NAME_PATTERN = f"(?:[a-zA-Z0-9]+|[a-zA-Z]{PCEN_CHAR}*-{PCEN_CHAR}*)"
ELEMENT_NAME_REGEX = re.compile(fr"^({ELEMENT_NAME_PATTERN})$", re.VERBOSE)

# This regular expression handles broad tokenization. There are named groups
# for each type of token: "text", text that exists outside opening & closing
# tags; "comment" for HTML comments, "raw_text_element", which matches
# `<script>`, `<style>`, `<textarea>` and `<title>` elements in their entirety
# -- the opening tag, inner text (if any), and closing tag; "tag", which
# matches HTML5 DOCTYPE declarations, opening tags, void element tags and
# closing tags. There is a special rule for `<pre>`'s opening tag because
# newlines immediately following those tags are **NOT** part of the inner text
# per section 12.1.2.5 of the WHATWG HTML specification
# (<https://html.spec.whatwg.org/multipage/syntax.html#element-restrictions>):
#
# > A single newline may be placed immediately after the start tag of pre and
# > textarea elements. This does not affect the processing of the element. The
# > otherwise optional newline must be included if the element's contents
# > themselves start with a newline (because otherwise the leading newline in
# > the contents would be treated like the optional newline, and ignored).
#
# Since `<textarea>` is a raw text element, the logic for a newline after its
# opening tag is handled in the "html_to_raw_text_element_nodes" function.
#
# In a well formed document, there should never be any gaps between the strings
# that match this regular expression.
HTML_CHUNK_REGEX = re.compile(
    fr"""
    (?P<text>[^<>]+)
    |
    (?P<comment><!-- .*? -->)
    |
    (?P<raw_text_element>
        # Not escapable
        <script (?:\s*|\s+[^>]*)> .*? </script \s*>
        |
        <style (?:\s*|\s+[^>]*)> .*? </style \s*>
        |
        # Escapable
        <textarea (?:\s*|\s+[^>]*)> .*? </textarea \s*>
        |
        <title (?:\s*|\s+[^>]*)> .*? </title \s*>
    )
    |
    (?P<tag>
        <!DOCTYPE \s+ html \s*>
        |
        <pre\b[^>]*>\n?
        |
        # Generic start tag
        <{ELEMENT_NAME_PATTERN} [^>]*>
        |
        # End tag
        </{ELEMENT_NAME_PATTERN} \s*>
    )
    """,
    re.ASCII | re.DOTALL | re.IGNORECASE | re.VERBOSE
)

# From section 12.1.2.3 of the WHATWG HTML specification, version 5.2
# (<https://html.spec.whatwg.org/multipage/syntax.html#attributes-2>):
#
# > Attributes have a name and a value. Attribute names must consist of one or
# > more characters other than controls, U+0020 SPACE, U+0022 ("), U+0027 ('),
# > U+003E (>), U+002F (/), U+003D (=), and noncharacters. In the HTML syntax,
# > attribute names, even those for foreign elements, may be written with any
# > mix of ASCII lower and ASCII upper alphas. Attribute values are a mixture
# > of text and character references, except with the additional restriction
# > that the text cannot contain an ambiguous ampersand.
ATTRIBUTE_IN_TAG_REGEX = re.compile(
    r"""
    (?:^|\s+)([^\s\000-\037"'>/=]+)
    (?:\s*=\s*(
        # Double quoted value
        "[^"]*"
        |
        # Single quoted value
        '[^']*'
        |
        # Unquoted value
        [^"'`=<>\s]+
    ))?
    """,
    re.ASCII | re.DOTALL | re.VERBOSE
)
ATTRIBUTE_NAME_REGEX = re.compile(
    r"""
    ^[^\s\000-\037"'>/=]+$
    """,
    re.ASCII | re.DOTALL | re.VERBOSE
)

# Per section 12.1.2.6 of the WHATWG HTML specification
# (<https://html.spec.whatwg.org/multipage/syntax.html# -> strcdata-rcdata-restrictions>),
# raw text elements' inner text cannot contain partial closing tags for the
# parent element:
#
# > The text in raw text and escapable raw text elements must not contain any
# > occurrences of the string "</" (U+003C LESS-THAN SIGN, U+002F SOLIDUS)
# > followed by characters that case-insensitively match the tag name of the
# > element followed by one of U+0009 CHARACTER TABULATION (tab), U+000A LINE
# > FEED (LF), U+000C FORM FEED (FF), U+000D CARRIAGE RETURN (CR), U+0020
# > SPACE, U+003E GREATER-THAN SIGN (>), or U+002F SOLIDUS (/).
#
# This regular expression matches all partial closing tags present in a text.
# The "name" capture group can be compared to the name of the parent element to
# see whether the partial closing tag is allowed.
PARTIAL_CLOSING_TAG_REGEX = re.compile(
    r"""
    </(?P<name>[a-zA-Z-]+) [\s>/]
    """,
    re.ASCII | re.DOTALL | re.VERBOSE
)

# Although vertical tabs and form feeds are whitespace characters in both
# traditional ASCII character classes and the Unicode Character Database,
# browsers treat those two characters differently from spaces, carriage returns
# and horizontal tabs. To make matters worse, handling of leading & trailing
# form feeds and vertical tabs differs across browsers and, in the case of
# current Firefox releases, differ among the two characters:
#
#     Body HTML            Firefox innerText  Chrome innerText
#     ---------            -----------------  ----------------
#     <p>^K^KBlah^K^K</p>  "\v\vBlah"         "\v\vBlah\v\v"
#     <p>Blah^K^KBlah</p>  "Blah\v\vBlah"     "Blah\v\vBlah"
#
#     <p>^L^LBlah^L^L</p>  "Blah"             "\f\fBlah\f\f"
#     <p>Blah^L^LBlah</p>  "Blah\f\fBlah"     "Blah\f\fBlah"
#
# With respect to these two characters, Node.rendered_text should generally
# produce text that more closely resembles what innerText returns on Chrome
# since neither "\v" nor "\f" are present in the whitespace patterns. This
# library's author favored Chrome's approach because by default, browsers
# following the CSSWG's recommendations at the time of this writing should
# render these characters with visible glyphs;
# <https://www.w3.org/TR/2021/CRD-css-text-3-20210422/#white-space-processing>
# reads:
#
# > Control characters (Unicode category Cc)—other than tabs (U+0009), line
# > feeds (U+000A), carriage returns (U+000D) and sequences that form a segment
# > break—must be rendered as a visible glyph [...]
#
# For more information on Firefox's behavior, see
# <https://bugzilla.mozilla.org/show_bug.cgi?id=106311#c13>.
LINE_TRIM_REGEX = re.compile(r"[\r ]*\n[\r ]*")
SERIAL_NEWLINE_REGEX = re.compile(r"\r?\n\r?\n(?:\r?\n)+")
SERIAL_SPACE_REGEX = re.compile(r"[\r ]+")
TAB_TRIM_REGEX = re.compile(r"[\r ]*\t[\r ]*")

BLOCK_LEVEL_ELEMENTS = frozenset((
    # http://itman.in/en/html5-block-level-elements/
    # https://developer.mozilla.org/en-US/docs/Web/HTML/Block-level_elements
    "doctype", "address", "article", "aside", "blockquote", "body", "br",
    "button", "canvas", "caption", "col", "colgroup", "dd", "details",
    "dialog", "div", "dl", "dt", "embed", "fieldset", "figcaption", "figure",
    "footer", "form", "h1", "h2", "h3", "h4", "h5", "h6", "header", "hgroup",
    "hr", "li", "main", "map", "nav", "object", "ol", "output", "p", "pre",
    "progress", "section", "table", "tbody", "textarea", "tfoot", "th",
    "thead", "tr", "ul", "video"
))
HIDDEN_ELEMENTS = frozenset((
    # https://html.spec.whatwg.org/multipage/rendering.html#hidden-elements
    "area", "base", "basefont", "datalist", "embed", "head", "link", "meta",
    "noembed", "noframes", "param", "rp", "script", "source", "style",
    "template", "title", "track",
))
TABLE_GROUPING_ELEMENTS = frozenset((
    "col", "colgroup", "tbody", "tfoot", "thead", "tbody"
))
VOID_ELEMENTS = frozenset((
    # https://html.spec.whatwg.org/multipage/syntax.html#void-elements
    "area", "base", "br", "col", "doctype", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr"
))

# https://html.spec.whatwg.org/multipage/syntax.html#raw-text-elements
ESCAPABLE_RAW_TEXT_ELEMENTS = frozenset(("textarea", "title"))
UNESCAPABLE_RAW_TEXT_ELEMENTS = frozenset(("script", "style"))
RAW_TEXT_ELEMENTS = ESCAPABLE_RAW_TEXT_ELEMENTS | UNESCAPABLE_RAW_TEXT_ELEMENTS

PREFORMATTED_ELEMENTS = RAW_TEXT_ELEMENTS | {"pre"}

# These dictate the approach used handle tracking tainted HTML in functions
# that accept raw HTML. See Document.__init__ for details.
ASSUME_TAINTED = "ASSUME_TAINTED"
ASSUME_UNTAINTED = "ASSUME_UNTAINTED"
EXPLICIT = "EXPLICIT"

import typing
from typing import Callable, List, Optional, Tuple, Union, Iterable, Any, Mapping, Generator, Sequence
T = typing.TypeVar("T")
F = typing.TypeVar("F", bound=Callable[..., typing.Any])


def copydocs(donor):
    """
    Copy documentation from one function to the decorated function.

    Arguments:
    - donor (Callable): Documentation donor function.

    Returns (Callable)
    """
    def decorator(function: F) -> F:
        function.__doc__ = donor.__doc__
        return function

    return decorator


class Error(Exception):
    """
    Module-specific base exception class.
    """


class ParsingError(Error):
    """
    Exception raised when HTML could not be parsed.
    """


class UnclosedElementError(ParsingError):
    """
    Exception raised when an element is not closed.
    """


class DuplicateAttributeError(Error):
    """
    Exception raised when an attribute is defined more than once in a tag.
    """


class IncompatibleElementError(Error):
    """
    Exception raised when an operation cannot be performed on a node with an
    element with a certain type.
    """


class MissingContainerError(Error):
    """
    Exception raised when an operation that requires a node to be associated
    with a container is executed on a node without a container.
    """


class InvalidAttributeNameError(Error):
    """
    Exception raised when an operation involving attributes receives a value
    that is not a valid attribute name; for more details, see
    <https://html.spec.whatwg.org/multipage/syntax.html#attributes-2>.
    """


class InvalidClassNameError(Error):
    """
    Exception raised when an operation involving HTML class names receives a
    value that is not a valid class name.
    """


class InvalidElementNameError(Error):
    """
    Exception raised when an operation involving HTML element names receives a
    value that is not a valid element name.
    """


class InvalidHierarchyError(Error):
    """
    Exception raised when an operation would create an invalid hierarchy of
    nodes.
    """


class ReadOnlyAttributesError(Error):
    """
    Exception raised when attempting to modify read-only attributes.
    """


class TaintedHTML(collections.UserString):
    """
    A thin wrapper around the built-in string type for tainted HTML i.e.
    content provided by an untrusted source. Any operation involving an
    instance of this class returns a untainted string (a "str" instance).
    """
    def __init__(self, html):
        """
        Arguments:
        - html (str): Tainted HTML.
        """
        self.data = html

    def __repr__(self):
        return f"{self.__class__.__name__}({self.data!r})"

    def __getattribute__(self, name):
        if name == "data":
            return object.__getattribute__(self, name)
        else:
            return getattr(self.data, name)

    def __getitem__(self, *args, **kwargs):
        return self.data.__getitem__(*args, **kwargs)


class Node:
    """
    All of the parts that make up an HTML document are represented as by Node
    objects. This class implements shared functionality used by derived types
    and outlines the core contracts & convections used by this library. The
    Node class is only exposed for type checking purposes and should never be
    instantiated directly. All classes derived from the Node class implement
    the methods "is_text", "is_comment", "is_element" and "is_doctype" which
    can be used in lieu of "isinstance" to determine a node's type.
    """
    _end_tag = False

    # To minimize the amount of circular references between this class and its
    # derivatives, is_text/is_comment/is_element/is_doctype is used in place of
    # isinstance(..., Text/Comment/Element/DocumentType) for
    # methods implemented in this class.
    def __init__(self, *, container=None, parent=None, source=None):
        """
        Arguments:
        - container (Optional[List[Node]]): The node's container. This may be
          None if the node does not yet have a container.
        - parent (Optional[Parentable]): The node's parent. This may be None if
          the node does not have a parent.
        - source (Optional[str]): The node's HTML source.
        """
        if type(self) == Node:
            raise TypeError("The Node class cannot be instantiated directly")

        if parent and container is not parent._container:
            raise ValueError(
                "The container is not the same as the parent's container"
            )

        self._attributes: Optional[Attributes] = None
        self._pair: Optional[Node] = None
        self._name: Optional[str] = None
        self._text: Optional[str] = None
        self._preformatted: Optional[bool] = None

        self._set_parent(parent)
        self._container: Optional[List[Node]] = container
        self._html = source

    def __str__(self):
        """
        Return HTML representing this node.
        """
        return self.html

    def __repr__(self):
        return f"{self.__class__.__name__}(source={self.html!r})"

    @property
    def name(self):
        """
        Return this tag's name or None if it does not have one.

        Returns (Optional[str]): Tag name.
        """
        return None

    @property
    def _edges(self):
        """
        A tuple containing two indexes that point to this node and, if it has
        one, its complement. If the node is unpaired, both indexes will be the
        same. Both indexes are inclusive of the positions of the corresponding
        elements.

        Returns (Tuple[int, int]): Tuple with edge indexes.
        """
        if self._container is None:
            raise MissingContainerError("Node does not have a container")

        index = self._container.index(self)
        return (index, index)

    def _set_parent(self, value):
        """
        Set the node's parent element.

        Arguments:
        - value (Optional[Parentable]): New parent element.
        """
        # The way a text node is converted to HTML depends on its parent
        # element, so the cached HTML representation is deleted when a text
        # node's parent changes.
        self._html = None
        self._parent = value
        self._preformatted = None

    def is_text(self):
        """
        Return True if this is a text node or False otherwise.

        Returns (bool)
        """
        return False

    def is_comment(self):
        """
        Return True if this is a comment node or False otherwise.

        Returns (bool)
        """
        return False

    def is_element(self):
        """
        Return True if this is an element node or False otherwise.

        Returns (bool)
        """
        return False

    def is_doctype(self):
        """
        Return True if this is a document type declaration node or False
        otherwise.

        Returns (bool)
        """
        return False

    def _can_have_children(self):
        """
        Return True if this node can have children or False otherwise.

        Returns (bool)
        """
        if isinstance(self, Document):
            return True

        if isinstance(self, Element):
            return not self.void and not self._self_closing

        return False

    def copy(self):
        """
        Create a copy of this node and any children.

        Returns (Node)
        """
        return parse_html(self.html, tainted=False)

    @property
    def visible_element(self):
        """
        True if this node is an element that is not hidden and False otherwise.

        Returns (bool)
        """
        if not isinstance(self, Element) or (self._attributes and "hidden" in self):
            return False

        if self._name in HIDDEN_ELEMENTS:
            return False

        parent = self._parent

        while parent:
            if parent._name in HIDDEN_ELEMENTS:
                return False

            parent = parent._parent

        return True

    @property
    def block_level_element(self):
        """
        True if this node is a block-level element or False otherwise.

        Returns (bool)
        """
        return self._name in BLOCK_LEVEL_ELEMENTS

    @property
    def unescapable_raw_text_element(self):
        """
        True if this node is an unescapable raw text element or False
        otherwise.

        Returns (bool)
        """
        return self._name in UNESCAPABLE_RAW_TEXT_ELEMENTS

    @property
    def raw_text_element(self):
        """
        True if this node is a raw text element or False otherwise.

        Returns (bool)
        """
        return self._name in RAW_TEXT_ELEMENTS

    def is_first_child(self):
        """
        Return True if this node is the first of its parent's children or False
        otherwise.

        Raises:
        - MissingContainerError: Node does not have a container.

        Returns (bool)
        """
        if self._container is None:
            raise MissingContainerError("Node does not have a container")

        if self._parent:
            return self._parent.child_nodes[0] is self

        return self._container[0] is self

    @property
    def html(self):
        """
        HTML representation of this node.
        """
        raise NotImplementedError("Raw nodes have no HTML representation")

    @property
    def parent(self):
        """
        Return this Node's parent or None if it does not have one.

        Returns (Optional[Parentable])
        """
        return self._parent

    def remove(self):
        """
        Remove this node and its descendants. The result of further operations
        on the removed nodes is undefined.

        Raises:
        - InvalidHierarchyError: The removal of the node would case a parent
          element to be closed prematurely.
        """
        assert self._container is not None

        first, last = self._edges

        if self._parent and self._parent.unescapable_raw_text_element:
            parent_first, parent_last = self._parent._edges
            before = self._container[parent_first + 1:first]
            after = self._container[last + 1:parent_last]
            new_inner_text = "".join(n._text or "" for n in before + after)

            if text_closes_element(self._parent._name, new_inner_text):
                raise InvalidHierarchyError(
                    f"Change would close parent <{self._parent._name}> element"
                )

        del self._container[first:last + 1]
        self._container = None

    def insert_adjacent(self, position, content, *, normalize=False,
      tainted=None):
        """
        Insert HTML nodes in various position relative to this node.

        Arguments:
        - position (str): A string that determines where the additional content
          is inserted. This must be one of the following:
          - "beforebegin": Insert the content before this node.
          - "afterbegin": Insert the content after this node's start tag. This
            cannot be used with void elements.
          - "beforeend": Insert the content before this node's end tag. This
            cannot be used with void elements.
          - "afterend": Insert the content after this node.
        - content (HTML): Either a string of HTML, a single Node object or an
          iterable of Node objects.
        - normalize (bool): When this is True, normalize the inserted and
          adjacent content.
        - tainted (Optional[bool]): Value indicating whether the content is
          tainted HTML. This can be a boolean or, if a taint tracking strategy
          is set, None to use that configured default. If the content is not a
          string, the value of this argument is ignored.

        Raises:
        - ValueError:
          - This node or one of the nodes to be inserted does not have a
            container. The latter condition only applies to element nodes for
            non-void elements.
          - The "position" argument is invalid.
          - The "tainted" argument is None, but the container is configured to
            require an explicit indication of whether inserted HTML is tainted
        - TypeError:
          - The "content" argument is not a string, Node object or an iterable.
          - The "content" argument is an iterable with one or more members that
            are not Node objects.
        """
        nodes: List[Node]
        root: Parentable

        if self._container is None:
            raise MissingContainerError("Node does not have a container")

        if position in ("afterbegin", "beforeend"):
            #if not isinstance(self, Parentable) or not self._can_have_children():
            if not self._can_have_children():
                raise ValueError(
                    f"{position!r} is only valid when a node can have children"
                )

            assert isinstance(self, Parentable)
            root = self
        elif position in ("beforebegin", "afterend"):
            assert self._parent is not None
            root = self._parent
        else:
            raise ValueError(f"{position!r} is not a valid position")

        if isinstance(content, str):
            unrolled = False

            if root.unescapable_raw_text_element:
                nodes = [Text(content)]
            else:
                if tainted is None:
                    head = self._container[0]
                    assert isinstance(head, (Element, Document))

                    if head._taint_tracking == EXPLICIT:
                        raise ValueError(
                            "Caller must indicate whether the input is tainted"
                        )

                    tainted = head._taint_tracking == ASSUME_TAINTED

                nodes = list(parse_html(content, tainted))
        else:
            unrolled = True
            nodes = unroll(content)

            if self in nodes:
                cleanup_old_parents(nodes, rollback=True)
                raise InvalidHierarchyError(
                    "Inserted nodes cannot include reference node"
                )

        if self._can_have_children() and position.endswith("end"):
            assert self._pair is not None
            reference_node: Node = self._pair
            _, insertion_index = self._edges
        else:
            reference_node = self
            insertion_index, _ = self._edges

        if position.startswith("before"):
            arrangement = nodes + [reference_node]
        elif position.startswith("after"):
            arrangement = [reference_node] + nodes

        try:
            if root.raw_text_element:
                for node in nodes:
                    if not isinstance(node, Text):
                        raise InvalidHierarchyError(
                            "Raw text element children must be text nodes"
                        )

                if root.unescapable_raw_text_element:
                    assert root._container is not None
                    first, last = root._edges
                    preview = root._container[first:last + 1]
                    adjusted_index = insertion_index - first
                    preview[adjusted_index:adjusted_index + 1] = arrangement
                    new_inner_text = "".join(n._text or "" for n in preview[1:-1])

                    if text_closes_element(root._name, new_inner_text):
                        raise InvalidHierarchyError(
                            f"Change would close parent <{root._name}> element"
                        )
        except Exception:
            if unrolled:
                cleanup_old_parents(nodes, rollback=True)

            raise

        self._container[insertion_index:insertion_index + 1] = arrangement
        original_root_parent = nodes[0]._parent

        for node in nodes:
            node._preformatted = None

            if hasattr(node, "_taint_tracking"):
                assert isinstance(node, (Element, Document))
                del node._taint_tracking

            if node._container is not self._container:
                if node._container:
                    node._container.remove(node)

                node._container = self._container

            if node._parent is None or node._parent is original_root_parent:
                node._set_parent(root)

        if unrolled:
            cleanup_old_parents(nodes, rollback=False)

        if normalize:
            root.normalize()

    def replace_with(self, content, *, normalize=False, tainted=None):
        """
        Replace this node with another node or multiple other nodes.

        Arguments:
        - content (HTML): Either a string of HTML, a single Node object or an
          iterable consisting of node objects.
        - normalize (bool): When this is True, normalize the newly inserted and
          surrounding content.
        - tainted (Optional[bool]): Value indicating whether the content is
          tainted HTML. This can be a boolean or, if a taint tracking strategy
          is set, None to use that configured default. If the content is not a
          string, the value of this argument is ignored.
        """
        if self._parent and self._parent.unescapable_raw_text_element:
            with elide_then_remove(self):
                self.insert_adjacent(
                    "afterend", content, normalize=normalize, tainted=tainted
                )
        elif isinstance(self, Text) and normalize:
            # Using "beforebegin" with normalization ensures that the
            # normalization process takes care of deleting this node.
            with elide_then_remove(self, remove=False):
                self.insert_adjacent(
                    "beforebegin", content, normalize=True, tainted=tainted
                )
        else:
            self.insert_adjacent(
                "afterend", content, normalize=normalize, tainted=tainted
            )
            self.remove()

    @property
    def siblings(self):
        """
        A tuple consisting of siblings this nodes siblings. The first entry in
        the tuple contains the preceding nodes, and the second entry contains
        the following nodes.

        Returns (tuple)
        """
        before: Tuple[Node, ...] = tuple()
        after: Tuple[Node, ...] = tuple()

        if self._parent:
            parent_child_nodes = self._parent.child_nodes
            location = parent_child_nodes.index(self)
            before = parent_child_nodes[:location]
            after = parent_child_nodes[location + 1:]

        return before, after

    # TODO: rename to previous_sibling
    @property
    def before(self):
        """
        The node immediately preceding this node or None if one does not exist.

        Returns (Optional[Node])
        """
        if self._parent:
            parent_child_nodes = self._parent.child_nodes
            location = parent_child_nodes.index(self)

            if location > 0:
                return parent_child_nodes[location - 1]

    # TODO: rename to next_sibling
    @property
    def after(self):
        """
        Return the node immediately following this node.

        Returns (Optional[Node]): The following node or None if there is no
        following node.
        """
        if self._parent:
            parent_child_nodes = self._parent.child_nodes
            location = parent_child_nodes.index(self)

            if (location + 1) < len(parent_child_nodes):
                return parent_child_nodes[location + 1]

    @property
    def previous_element_sibling(self):
        if self._parent:
            parent_children = self._parent.children
            location = parent_children.index(self)

            if location > 0:
                return parent_children[location - 1]

    @property
    def next_element_sibling(self):
        if self._parent:
            parent_children = self._parent.children
            location = parent_children.index(self)

            if (location + 1) < len(parent_children):
                return parent_children[location + 1]

    def rendered_text(self, *, exclude=()):
        """
        Return a string consisting of all text that might be rendered by a
        graphical browser for this node. This is comparable to
        "HTMLElement.innerText" for JavaScript DOM objects, but since this
        library is not CSS-aware and does not do any actual rendering, there
        may be significant discrepancies.

        Arguments:
        - exclude (Iterable): Iterable of tag names whose contents should not
          be rendered. If only one tag should be excluded, this argument can be
          a string.

        Returns (str): A string.
        """
        if isinstance(exclude, str):
            exclude = (exclude, )
        else:
            exclude = tuple(exclude)

        # This function uses two lists to generate the rendered form. The
        # "formatted" list contains blocks of text that are already formatted
        # either by being placed there by the "process_backlog" function or
        # being placed there directly because no further processing should be
        # applied to a particular string. Text that should be subjected to
        # newline compaction and whitespace breaking & stripping is placed in
        # the backlog. When a preformatted piece of text is encountered or
        # there is no more text to be processed, the backlog is processed,
        # added to the formatted list and purged.
        formatted = list()
        backlog: List[str] = list()

        pending_tab = False
        must_insert_table_cell_tab = False
        lstrip = True
        rstrip = True
        skip_until = None

        def process_backlog(*, finalize=False):
            """
            Apply whitespace processing rules to strings in the backlog and
            move them to the formatted list.

            Arguments:
            - finalize (bool): Set to True to indicate that all nodes have been
              processed and the backlog should be processed for the last time.
            """
            if not backlog:
                return

            # Combine the backlog strings into a single block, and clear the
            # list.
            block = "".join(backlog)
            del backlog[:]

            # Trim whitespace around table cell tabs.
            if pending_tab:
                block = TAB_TRIM_REGEX.sub("\t", block)

            # Convert the backlog text into a formatted block by trimming
            # leading and trailing whitespace on each line, converting carriage
            # returns to spaces, truncating serial runs of whitespace to a
            # single space, and truncating serial runs of 3 or more newlines to
            # 2.
            block = (
                SERIAL_NEWLINE_REGEX.sub(
                    "\n\n",
                    SERIAL_SPACE_REGEX.sub(
                        " ", LINE_TRIM_REGEX.sub("\n", block)
                    )
                )
            )

            # The rstrip value only applies to the last processing operation
            # after the loop is done hence the use of "finalize."
            if lstrip and finalize and rstrip:
                block = block.strip("\n ")
            elif lstrip:
                block = block.lstrip("\n ")
            elif finalize and rstrip:
                block = block.rstrip("\n ")

            formatted.append(block)

        # At the time of this writing, the generation of innerText is defined
        # in section 3.2.7 of the WHATWG's HTML Standard, but this code only
        # loosely follows it (see quoted comments) due to limitations of this
        # library. The logic was determined by experimenting with HTML and the
        # value of the innerText property of a node in Chrome and Firefox.
        if self._can_have_children:
            assert isinstance(self, Parentable)
            iteratee = self._children
        else:
            iteratee = (self, )

        for node in iteratee:
            if skip_until or isinstance(node, Comment) or isinstance(node, DocumentType):
                if skip_until is node:
                    skip_until = None

                continue

            rstrip = True

            if isinstance(node, Text):
                # > 4. If node is a Text node, then for each CSS text box
                # > produced by node, in content order, compute the text of the
                # > box after application of the CSS 'white-space' processing
                # > rules and 'text-transform' rules, set items to the list of
                # > the resulting strings, and return items.
                if node.preformatted:
                    process_backlog()
                    formatted.append(node._text)
                    lstrip = False
                    rstrip = False
                    pending_tab = False
                else:
                    # All whitespace in non-preformatted text nodes are treated
                    # as spaces.
                    backlog.append(
                        node._text.replace("\n", " ").replace("\t", " ")
                    )
            elif node._name == "br":
                # > 5. If node is a br element, then append a string containing
                # > a single U+000A LF code point to items.
                process_backlog()
                formatted.append("\n")
                lstrip = True
                rstrip = False
                pending_tab = False
            elif not node.visible_element or node._name in exclude:
                skip_until = node._pair
            elif node._name in TABLE_GROUPING_ELEMENTS:
                # Table grouping elements are elements that should not have a
                # direct impact on which text is rendered even though they are
                # block elements. This is used to prevent the insertion of
                # newlines where browsers would not insert them when rendering
                # these elements for innerText.
                pass
            elif node._name in ("td", "th"):
                # > 6. If node's computed value of 'display' is 'table-cell',
                # > and node's CSS box is not the last 'table-cell' box of its
                # > enclosing 'table-row' box, then append a string containing
                # > a single U+0009 TAB code point to items.
                if not node._end_tag and must_insert_table_cell_tab:
                    backlog.append("\t")
                    pending_tab = True

                must_insert_table_cell_tab = True
            elif node._name == "tr":
                # > 7. If node's computed value of 'display' is 'table-row',
                # > and node's CSS box is not the last 'table-row' box of the
                # > nearest ancestor 'table' box, then append a string
                # > containing a single U+000A LF code point to items.
                if node._end_tag:
                    must_insert_table_cell_tab = False
                else:
                    backlog.append("\n")
            elif node._name in ("li", "ol", "ul"):
                # List items have a unique default display type --
                # "display-list." They should be rendered so each list item
                # immediately follows the previous one a separate line, so a
                # newline is added at the start tag but not at the end tag as
                # is done for other block-level elements. Adding the newline at
                # the end tag would cause incorrect rendering when <li>
                # elements are nested, and both Firefox and Chrome seem to
                # insert newlines at the start tags.
                if node._name == "li" and not node._end_tag:
                    backlog.append("\n")
            elif node.block_level_element:
                # > 8. If node is a p element, then append 2 (a required line
                # > break count) at the beginning and end of items.
                # >
                # > 9. If node's used value of 'display' is block-level or
                # > 'table-caption', then append 1 (a required line break
                # > count) at the beginning and end of items.
                backlog.append("\n\n" if node._name == "p" else "\n")

        process_backlog(finalize=True)
        return "".join(formatted)


class Parentable(Node):
    """
    Parentable extends Node to implement common operations for nodes that may
    have child nodes (i.e. document and element nodes).
    """
    @property
    def _edges(self) -> Tuple[int, int]:
        if self._container is None:
            raise MissingContainerError("Node does not have a container")

        first = self._container.index(self)
        last = self._container.index(self._pair, first) if self._pair else first
        return (first, last)

    @property
    def _children(self):
        """
        Return a list of all nodes that are descendants of this node. This
        includes indirect descendants and nodes for end tags which are normally
        hidden.

        Returns (List[Node])
        """
        assert self._container
        first, last = self._edges
        return self._container[first + 1:last]

    @property
    def last_child_element(self):
        """
        Return this node's last child element.

        Returns (Optional[Node])
        """
        children = tuple(traverse(self._children, recurse=False))
        return children[-1] if children else None

    @property
    def html(self) -> str:
        first, last = self._edges
        return "".join(node.html for node in self._container[first:last + 1])

    @property
    def recursive_node_count(self) -> int:
        """
        TODO
        """
        return sum(getattr(node, "_end_tag", 0) for node in self._children)

    @property
    def child_nodes(self):
        """
        Return child elements, text and comment nodes.

        Returns (Tuple[Node, ...])
        """
        return tuple(
            traverse(self._children, comments=True, text=True, impalpable_spaces=True, recurse=False)
        )

    @property
    def children(self):
        """
        Return child elements.

        Returns (Tuple[Node, ...])
        """
        return tuple(traverse(self._children, recurse=False))

    @property
    def preformatted(self):
        """
        A boolean value indicating whether the node's text contents should be
        treated as preformatted text.

        Returns (bool)
        """
        if self._preformatted is None:
            if self._name in PREFORMATTED_ELEMENTS:
                self._preformatted = True
            elif self._parent:
                self._preformatted = self._parent.preformatted
            else:
                self._preformatted = False

        return self._preformatted

    def walk(self, *, text=False, impalpable_spaces=False, comments=False,
      doctypes=True, elements=True):
        """
        Recursively iterate over child nodes. The various keyword arguments can
        be used to limit which types of nodes are returned.

        Arguments:
        - text (bool): When this is True, walk text nodes.
        - impalpable_spaces (bool): When this is True, walk empty text nodes
          and text nodes composed of impalpable whitespace.
        - comments (bool): When this is True, walk comment nodes.
        - doctypes (bool): When this is True, walk nodes for document type
          tags.
        - elements (bool): When this is True, walk nodes for HTML elements.

        Returns (Tuple[Node, ...]): A tuple of Node objects.
        """
        return tuple(
            traverse(
                self._children,
                recurse=True,
                comments=comments,
                impalpable_spaces=impalpable_spaces,
                doctypes=doctypes,
                elements=elements,
                text=text,
            )
        )

    def get_element_by_name(self, name):
        """
        Get the first child element with the specified name.

        Arguments:
        - name (str)

        Returns (Optional[Element]): An Element node or None if no element with
        the specified name was found.
        """
        name = normalize_element_name(name)

        for node in self._children:
            if isinstance(node, Element) and not node._end_tag and node._name == name:
                return node

    def get_elements_by_name(self, name):
        """
        Get all child elements with the specified name.

        Arguments:
        - name (str)

        Returns (tuple): Element nodes.
        """
        name = normalize_element_name(name)
        elements = list()

        for node in self._children:
            if isinstance(node, Element) and not node._end_tag and node._name == name:
                elements.append(node)

        return tuple(elements)

    def get_element_by_id(self, id):
        """
        Get the element with the specified ID.

        Arguments:
        - id (str)

        Returns (Optional[Element]): An Element node or None if no element with
        the specified name was found.
        """
        for node in self._children:
            if isinstance(node, Element) and not node._end_tag and node.get("id") == id:
                return node

    def get_elements_by_class_name(self, name):
        """
        Get elements that have the specified class.

        Arguments:
        - name (str)

        Returns (tuple): Element nodes.
        """
        elements = list()

        for node in self._children:
            if isinstance(node, Element) and not node._end_tag and name in node.classes:
                elements.append(node)

        return tuple(elements)

    def normalize(self):
        """
        Normalize this node and any children by deleting empty text nodes and
        combining adjacent, non-empty text nodes into a single text node. The
        result of further operations on nodes removed by this function is
        undefined.
        """
        assert self._container is not None
        first, last = self._edges
        discard = list()
        last_text_node = None

        for index in range(first, last + 1):
            node = self._container[index]

            if not isinstance(node, Text):
                last_text_node = None
            elif not node._text:
                discard.append(index)
            elif last_text_node:
                last_text_node._text += node._text
                last_text_node._html = None
                discard.append(index)
            else:
                last_text_node = node

        for index in reversed(discard):
            del self._container[index]

    @property
    def text_content(self):
        """
        Return the text content of this node and all of its descendants.
        """
        chunks = list()

        for node in self._children:
            if isinstance(node, Text):
                chunks.append(node._text)

        return "".join(chunks)

    @property
    def inner_text(self):
        """
        Return the rendered text contents of this node and all of its
        descendants.
        """
        return self.rendered_text(exclude="noscript")

    @property
    def semantic_inner_text(self):
        """
        This property works like "inner_text", but it treats `<del>` elements
        as hidden.
        """
        return self.rendered_text(exclude={"del", "noscript"})

    def replace_children(self, content, *, tainted=None):
        """
        Replace this node's children.

        Arguments:
        - content (HTML): Either a string of HTML, a single Node object or an
          iterable consisting of node objects.
        - tainted (Optional[bool]): Value indicating whether the content is
          tainted HTML. This can be a boolean or, if a taint tracking strategy
          is set, None to use that configured default. If the content is not a
          string, the value of this argument is ignored.
        """
        if self.name in UNESCAPABLE_RAW_TEXT_ELEMENTS:
            with elide_then_remove(self.child_nodes):
                self.insert_adjacent("afterbegin", content, tainted=tainted)
        else:
            original_child_nodes = self.child_nodes
            self.insert_adjacent("afterbegin", content, tainted=tainted)

            for node in original_child_nodes:
                node.remove()

    @property
    def inner_html(self):
        """
        Get the HTML representation of this node and all of its descendants.

        Returns (str): HTML.
        """
        assert self._container
        first, last = self._edges
        return "".join(node.html for node in self._container[first + 1:last])

    @inner_html.setter
    def inner_html(self, value):
        """
        Set the inner HTML of the node.

        Arguments:
        - value (str): New HTML contents.
        """
        if not isinstance(value, str):
            raise TypeError("inner_html value must be a string")

        if self._container is None:
            tainted = None
        else:
            assert isinstance(self._container[0], (Element, Document))
            tainted = self._container[0]._taint_tracking != ASSUME_UNTAINTED

        self.replace_children(value, tainted=tainted)

    @property
    def void(self):
        """
        Return a boolean value indicating whether this node is a void element.

        Returns (bool): A boolean value.
        """
        return self.name in VOID_ELEMENTS

    def append_child(self, content, *, tainted=None):
        """
        Insert node(s) after this node's last child. This is essentially an
        alias for `self.insert_adjacent("beforeend", ...)`.

        Arguments:
        - content (HTML): Either a string of HTML, a single Node object or an
          iterable consisting of node objects.
        - tainted (Optional[bool]): Value indicating whether the content is
          tainted HTML. This can be a boolean or, if a taint tracking strategy
          is set, None to use that configured default. If the content is not a
          string, the value of this argument is ignored.

        Raises:
        - IncompatibleElementError: The Node is a void element which, by
          definition, cannot have any children.
        """
        if self.void:
            raise IncompatibleElementError(
                "Void elements cannot have children"
            )

        self.insert_adjacent("beforeend", content, tainted=tainted)


class Document(Parentable):
    """
    Document nodes are special nodes that encapsulate other nodes that
    altogether form a single document or document fragment. There can only be
    on Document node per container, and Document nodes cannot be made the
    children of any other nodes.
    """
    _name = None
    _parent = None
    parent = None
    void = False

    def __init__(self, content=None, *, tainted=None,
      taint_tracking=ASSUME_TAINTED):
        """
        Arguments:
        - content (Optional[str]): HTML source code of the document.
        - tainted (Optional[bool]): Value indicating whether the content is
          tainted HTML. This can be a boolean or, if a taint tracking strategy
          is set, None to use that configured default. If the content is not a
          string, the value of this argument is ignored.
        - taint_tracking (str): The approach used handle tracking tainted HTML
          in functions that operate on raw HTML strings:
          - ASSUME_TAINTED: Treat all HTML content as tainted by default. This
            is the default behavior.
          - ASSUME_UNTAINTED: Treat all HTML content as untainted by default.
          - EXPLICIT: Do not make any assumptions about whether HTML is
            tainted. Any functions that accept a "tainted" argument must have
            the value explicitly set to a boolean.
        """
        self._container = list()
        self._end_tag = True
        self._pair = self
        self._preformatted = False
        self._taint_tracking = taint_tracking

        self._container.extend((self, self))

        if content:
            self.append_child(content, tainted=tainted)

    @property
    def _edges(self) -> Tuple[int, int]:
        assert self._container
        return (0, len(self._container) - 1)

    def __repr__(self):
        return f'<document container-id="{id(self._container)}">'

    @property
    def html(self):
        """
        Return HTML for the document's children.
        """
        return "".join(node.html for node in self._container[1:-1])

    def remove(self):
        raise NotImplementedError("Document nodes cannot be removed")

    def replace_with(self, *args, **kwargs):
        raise NotImplementedError("Document nodes cannot be replaced")

    def insert_adjacent(self, position, content, *, normalize=False, tainted=None):
        """
        Insert HTML nodes in various position relative to this node.

        Arguments:
        - position (str): A string that determines where the additional content
          is inserted. This must be one of the following:
          - "beforebegin": Insert the content before this node.
          - "afterbegin": Insert the content after this node's start tag. This
            cannot be used with void elements.
          - "beforeend": Insert the content before this node's end tag. This
            cannot be used with void elements.
          - "afterend": Insert the content after this node.
        - content (HTML): Either a string of HTML, a single Node object or an
          iterable of Node objects.
        - normalize (bool): When this is True, normalize the inserted and
          adjacent content.
        - tainted (Optional[bool]): Value indicating whether the content is
          tainted HTML. This can be a boolean or, if a taint tracking strategy
          is set, None to use that configured default. If the content is not a
          string, the value of this argument is ignored.
        """
        if position not in ("beforeend", "afterbegin"):
            raise InvalidHierarchyError(
                "Cannot insert content outside a document"
            )

        super().insert_adjacent(position, content, normalize=normalize, tainted=tainted)


class Attributes(dict):
    """
    This class represents mappings of HTML attribute names to values. It has
    all the methods a normal "dict" object does, but their operations are
    constrained so attribute names are always normalized to ASCII lowercase,
    and attribute values must always be either True or str objects.
    Additionally, attributes associated with DocumentType objects cannot be
    modified after instantiation; any methods that have the ability to modify
    the mapping raise a ReadOnlyAttributesError.

    When Attributes are compared to a dictionary or dictionary-like object
    using `==` or `!=`, the comparison is done such that the keys of the other
    object are normalized prior to the comparison. In circumstances where this
    behavior is undesirable, the comparison should use the "dict" property e.g.
    `attribute.dict == other`.
    """
    def __init__(self, tag, *args, **kwargs):
        """
        Arguments:
        - tag (Optional[Tag]): Tag that owns the attributes.
        """
        if tag is not None and not isinstance(tag, Tag):
            raise ValueError("The 'tag' argument must be None or a Tag object")

        self._tag = None
        self._mapping: dict = dict()
        self.update(*args, **kwargs)
        self._tag = tag

    def __repr__(self):
        return f"{self.__class__.__name__}({self._mapping!r})"

    def __len__(self):
        return len(self._mapping)

    def __iter__(self):
        return iter(self._mapping)

    def __eq__(self, other):
        if isinstance(other, Attributes):
            return self._mapping == other._mapping
        elif not isinstance(other, dict):
            return False
        elif self._mapping == other:
            return True
        else:
            return self._mapping == Attributes(None, other)._mapping

    def __ne__(self, other):
        return not (self == other)

    def read_only_check(self):
        """
        Raise an exception if the attributes are read-only.

        Raises:
        - ReadOnlyAttributesError: The attributes are read-only.
        """
        if self._tag and isinstance(self._tag, DocumentType):
            raise ReadOnlyAttributesError(
                "Document type tag attributes cannot be modified"
            )

    def __delitem__(self, name):
        """
        Remove an attribute.

        Arguments:
        - name: Attribute name. This value is **not** case sensitive for ASCII
          characters.

        Raises:
        - ReadOnlyAttributesError: The attributes are read-only.
        - KeyError: The attribute mapping does not include the named attribute.
        - InvalidAttributeNameError: The attribute name does not conform to the
          HTML5 specification.
        """
        self.read_only_check()
        del self._mapping[normalize_attribute_name(name)]

    def __setitem__(self, name, value):
        """
        Set an attribute.

        Arguments:
        - name: Attribute name. This value is **not** case sensitive for ASCII
          characters.
        - value: Attribute value. This must be a string or, if the attribute is
          a boolean attribute, True.

        Raises:
        - ReadOnlyAttributesError: The attributes are read-only.
        - InvalidAttributeNameError: The attribute name does not conform to the
          HTML5 specification.
        - TypeError: The value is neither a string nor True.
        """
        self.read_only_check()
        name = normalize_attribute_name(name)

        if value is not True and not isinstance(value, str):
            raise TypeError(
                f"Invalid attribute value {value!r}; need str or True"
            )

        # The value of the existing variable is checked so the cached HTML
        # isn't unnecessarily expunged when an attribute's value is unchanged.
        if name not in self._mapping or self._mapping[name] != value:
            self._mapping[name] = value

            if self._tag:
                self._tag._html = None

    # TODO: are boolean returns as True or empty strings? Need to fix docs
    # either way -- either the Returns section or the description.
    def __getitem__(self, name):
        """
        Get an attribute's value. The value of boolean attributes is treated as
        an empty string (`""`).

        Arguments:
        - name: Attribute name. This value is **not** case sensitive for ASCII
          characters.

        Raises:
        - InvalidAttributeNameError: The attribute name does not conform to the
          HTML5 specification.
        - KeyError: The specified attribute is not set.

        Returns: A string or True.
        """
        return self._mapping[normalize_attribute_name(name)]

    def __contains__(self, name):
        """
        Return a boolean value indicating whether the attribute mapping
        includes a particular attribute.

        Arguments:
        - name: Attribute name. This value is **not** case sensitive for ASCII
          characters.

        Raises:
        - InvalidAttributeNameError: The attribute name does not conform to the
          HTML5 specification.

        Returns: A boolean value.
        """
        return normalize_attribute_name(name) in self._mapping

    def items(self) -> typing.ItemsView:
        return self._mapping.items()

    def keys(self) -> typing.KeysView:
        return self._mapping.keys()

    def values(self) -> typing.ValuesView:
        return self._mapping.values()

    def clear(self):
        """
        Remove all attributes.

        Raises:
        - ReadOnlyAttributesError: The attributes are read-only.
        """
        self.read_only_check()
        self._mapping.clear()

    def update(self, __other=None, **kwargs):
        """
        Update the attribute mapping.

        Arguments:
        - __other (Optional[Union[Mapping, Iterable]]): See dict.update.
        - kwargs (Any): See dict.update.

        Raises:
        - ReadOnlyAttributesError: The attributes are read-only.
        - ValueError: An attribute is defined multiple times i.e. two or more
          attribute values have the same normalized value.
        - TypeError: An attribute value is neither a string nor True.
        """
        self.read_only_check()
        other = __other  # "__" denotes positional-only arguments to mypy.

        if isinstance(other, Attributes):
            updates = other._mapping.copy()
            other = None
        else:
            updates = dict()

        # This check used to be 'if hasattr(other, "keys")' to match the
        # documented behavior of dict.update, but that caused issues with Mypy
        # (https://github.com/python/mypy/issues/1424).
        if isinstance(other, Mapping):
            for original_attribute in other.keys():
                attribute = normalize_attribute_name(original_attribute)

                if attribute in updates:
                    raise ValueError(
                        f"{attribute!r} attribute is defined multiple times"
                    )

                value = other[original_attribute]

                if not isinstance(value, str) and value is not True:
                    raise TypeError(
                        f"Invalid attribute value {value!r}; need str or True"
                    )

                updates[attribute] = value

            other = None

        for argument, value in itertools.chain(other or (), kwargs.items()):
            original_attribute = argument.strip("_").replace("_", "-")
            attribute = normalize_element_name(original_attribute)

            if attribute in updates:
                raise ValueError(
                    f"{attribute!r} attribute is defined multiple times"
                )

            if not isinstance(value, str) and value is not True:
                raise TypeError(
                    f"Invalid attribute value {value!r}; need str or True"
                )

            updates[attribute] = value

        self._mapping.update(updates)

        if self._tag:
            self._tag._html = None

    def get(self, name, default=None):
        """
        Get an attribute's value. The value of boolean attributes is treated as
        an empty string (`""`).

        Arguments:
        - name (str): Attribute name. This value is **not** case sensitive.
        - default (Any): This value is returned if the attribute in question
          does not exist.

        Returns (Any): A string, True or the value of the "default" variable.
        """
        return self._mapping.get(normalize_attribute_name(name), default)

    def copy(self: T) -> T:
        """
        This method always raises NotImplementedError. Attribute objects cannot
        be copied because a given tag can only have one set of attributes.
        """
        raise NotImplementedError("Attribute objects cannot be copied")

    @property
    def dict(self):
        """
        A dict representing the attribute mapping. Changes to the returned
        value do NOT affect the canonical mapping.

        Return (dict)
        """
        return self._mapping.copy()


class Tag(Parentable):
    """
    Tag implements features needed by any HTML nodes that are derived from
    non-comment tags. Specifically, this class handles getting & setting tag
    names, getting & setting attributes and generating HTML representing a tag
    or declaration.
    """
    def __init__(self, name, attributes=None, *, end_tag=False, pair=None,
      container=None, parent=None, source=None, self_closing=False):
        """
        Arguments:
        - name (str): Name of the tag.
        - attributes (Optional[Mapping]): Tag attributes.
        - end_tag (bool): Value indicating whether the tag is an end tag.
        - pair (Optional[Tag]): The tag's complement; for an end tag, the is
          the opening tag, and for an opening tag, this is the end tag.
        - container (Optional[List[Node]]): The tag's container. This may be
          None if the node does not yet have a container.
        - parent (Optional[Tag]): The tag's parent. This may be None if the tag
          does not have a parent.
        - source (Optional[str]): The tag's HTML source code.
        - self_closing: TODO
        """
        super().__init__(container=container, parent=parent, source=source)

        self._end_tag = end_tag
        self._pair = pair
        self._self_closing = self_closing
        self.name = name

        if not end_tag:
            self._attributes = Attributes(self, attributes)
        elif attributes is not None:
            raise ValueError("End tags cannot have attributes")

        if pair:
            pair._pair = self

        self._html = source

    @classmethod
    def _configure(cls, *args, **kwargs):
        """
        This method is used to define a node's properties in a way that
        bypasses any subclasses' "__init__" methods. Since the class
        constructors are the public interface, certain internal/private
        attributes cannot be to be configured using the normal instantiation
        process. The "_configure" method is a backdoor that offers more
        control.

        Arguments:
        - args: Refer to Tag.__init__.
        - kwargs: Refer to Tag.__init__.

        Returns: An instance of the "cls" argument class.
        """
        obj = cls.__new__(cls)
        Tag.__init__(obj, *args, **kwargs)
        return obj

    @property
    def attributes(self):
        """
        Mapping of tag attributes.
        """
        return self._attributes

    @attributes.setter
    def attributes(self, value):
        new_attributes = Attributes(self, value)
        self.attributes.clear()
        self.attributes.update(new_attributes)

    @copydocs(Attributes.__setitem__)
    def __setitem__(self, name, value):
        self.attributes[name] = value

    @copydocs(Attributes.__contains__)
    def __contains__(self, name):
        return name in self.attributes

    @copydocs(Attributes.__getitem__)
    def __getitem__(self, name):
        return self.attributes[name]

    @copydocs(Attributes.__delitem__)
    def __delitem__(self, name):
        del self.attributes[name]

    @copydocs(Attributes.update)
    def update(self, *args, **kwargs):
        self.attributes.update(*args, **kwargs)

    @copydocs(Attributes.get)
    def get(self, name, default=None):
        return self.attributes.get(name, default)

    @copydocs(Attributes.clear)
    def clear(self):
        self.attributes.clear()

    @property
    def html(self):
        """
        Return an HTML representation of this node as a string.

        Returns (str): HTML source code.
        """
        if isinstance(self._html, (type(None), TaintedHTML)):
            name = "!DOCTYPE" if isinstance(self, DocumentType) else self._name
            parts = ["</" if self._end_tag else "<", name]

            if self.attributes:
                for name, value in self.attributes.items():
                    parts.extend((" ", name))

                    if value is not True:
                        parts.extend(('="', html.escape(value), '"'))

            parts.append(" />" if self._self_closing else ">")

            # Refer to comment for the "tag" pattern in HTML_CHUNK_REGEX.
            if self._name in ("pre", "textarea"):
                parts.append("\n")

            self._html = "".join(parts)

        return self._html

    @property
    def name(self):
        """
        Return this tag's name or None if it does not have one.

        Returns (Optional[str]): Tag name.
        """
        return self._name

    @name.setter
    def name(self, value: str):
        """
        Set the name of the node.

        Raises:
        - IncompatibleElementError: The new name is that of a void element
          while the original name is not a void element or vice-versa.
        - InvalidHierarchyError:
          - The inner text of the node would cause the renamed element to be
            prematurely closed.
          - The new name would make the element a raw text element, but one or
            more child nodes are not text nodes.
        """
        value = normalize_element_name(value)

        if value == "doctype" and not isinstance(self, DocumentType):
            raise ValueError(
                "The name 'doctype' is only valid for doctype tags"
            )

        if self._name:
            # Do nothing if the name is unchanged so the cached HTML isn't
            # unnecessarily expunged.
            if value == self._name:
                return

            if (value in VOID_ELEMENTS) != self.void:
                raise IncompatibleElementError(
                    f"New element must also be {['non-', ''][self.void]}void"
                )

            if text_closes_element(value, self.inner_text):
                raise InvalidHierarchyError(
                    f"Inner text would close <{value}> element after rename"
                )

            if value in RAW_TEXT_ELEMENTS:
                for node in self._children:
                    if not isinstance(node, Text):
                        raise InvalidHierarchyError(
                            f"New <{value}> node would have non-text children"
                        )

            preformatted_changed = (
                self._name in PREFORMATTED_ELEMENTS !=
                value in PREFORMATTED_ELEMENTS
            )

            if preformatted_changed:
                self._preformatted = None

            for node in self._children:
                # If the preformatted status will change, expunge the HTML
                # cache of all children. Otherwise, only expunge the HTML cache
                # of nodes that are direct descendants of the renamed node.
                if preformatted_changed or node._parent == self:
                    node._html = None
                    node._preformatted = None

        # The first time the element's name is set, the html cache is left
        # untouched since that means this is being called from __init__.
        if self._pair:
            if self._name:
                self._pair._html = None

            self._pair._name = value

        if self._name:
            self._html = None

        self._name = value


class Element(Tag):
    """
    Element extends Tag to implement functions for managing HTML
    element classes and the "is_element" method so it always returns True.
    """
    def __init__(self, name, children=None, attributes=None, *, parent=None,
      tainted=None, taint_tracking=ASSUME_TAINTED, **kwattr):
        """
        Arguments:
        - children: When this is given, it will be come the children of the
          newly created element. This is done using Node.append_child; refer to
          its documentation of the "content" argument for more details.
        - attributes: A dictionary mapping HTML attribute names to desired
          values.
        - parent: When this is given, the newly created node will be appended
          to it via `parent.append_child`.
        - kwattr: All other keyword arguments will be converted to element
          attribute values. The keyword argument names are translated to HTML
          attribute names via `name.strip("_").replace("_", "-")`.
        - tainted: Value indicating whether the content is tainted HTML. This
          can be a boolean or, if a taint tracking strategy is set, None to use
          that configured default. If the content is not a string, the value of
          this argument is ignored.
        - taint_tracking: The approach used handle tracking tainted HTML
          dictated by the following values. See Document.__init__ for details.
          If the element is added to an existing document, the document's value
          of "taint_tracking" takes precedence.
        """
        container = [self]
        super().__init__(name, attributes, container=container)
        self.attributes.update(attributes, **kwattr)

        if not self.void:
            self._taint_tracking = taint_tracking
            container.append(
                Element._configure(
                    name,
                    end_tag=True,
                    pair=self,
                    container=container,
                )
            )

        if children:
            self.append_child(children, tainted=tainted)

        if parent:
            parent.append_child(self)

    def is_element(self):
        """
        Return True if this is an element node or False otherwise.
        """
        return True

    def is_first_child_element(self):
        """
        Return True if this is Node is the first child element of its parent or
        False otherwise.
        """
        if not self._parent:
            raise ValueError("Orphaned nodes cannot be children")

        for node in self._parent.children:
            return node is self

    @property
    def classes(self):
        """
        Return frozenset of classes applied to this node.

        Returns:
        - frozenset
        """
        return frozenset(self.get("class", "").split())

    def add_class(self, name):
        """
        Add a new class to the element.

        Arguments:
        - name: Class name.

        Raises:
        - InvalidClassNameError: The "name" argument is not a valid HTML class
          name.

        Returns: True if the class was added or False if the element already
        included the class.
        """
        assert_valid_class_name(name)
        classes = self.get("class", "").split()

        if name not in classes:
            self["class"] = " ".join(classes + [name])
            return True

        return False

    def remove_class(self, name):
        """
        Remove a class from the element.

        Arguments:
        - name: Class name.

        Raises:
        - InvalidClassNameError: The "class" argument is not a valid HTML class
          name.

        Returns: True if the class was removed or False if the element did not
        have the class.
        """
        assert_valid_class_name(name)
        classes = self.get("class", "").split()

        if name in classes:
            self["class"] = " ".join(c for c in classes if c != name)
            return True

        return False


class DocumentType(Tag):
    """
    DocumentType extends Tag to implement functions restricting the attributes
    that may be changed and also changes the tag name constraints so the only
    valid name is "!DOCTYPE" matched case insensitively. This class also
    overrides the "is_doctype" method so it returns True.
    """
    def __init__(self, *, parent=None):
        """
        Arguments:
        - parent: When this is given, the newly created node will be appended
          to it via `parent.append_child`.
        """
        super().__init__("doctype", {"html": True})

        self._name = "doctype"

        if parent:
            parent.append_child(self)

    def is_doctype(self):
        return True

    @property
    def name(self):
        """
        Return this tag's name. This is always "doctype".

        Returns (str): Tag name.
        """
        return "doctype"

    @name.setter
    def name(self, _):
        if self._name:
            raise NotImplementedError("DocumentType names cannot be changed")

    @property
    def child_nodes(self):
        raise NotImplementedError("DocumentType nodes cannot have children")

    @property
    def children(self):
        raise NotImplementedError("DocumentType nodes cannot have children")


class CharacterData(Node):
    """
    CharacterData extends Node to implement support for instantiating nodes
    that make use of the "text" property.
    """
    def __init__(self, text, *, container=None, parent=None, source=None):
        super().__init__(container=container, parent=parent, source=source)
        self.text = text

    @classmethod
    def _configure(cls, *args, **kwargs):
        """
        This method is used to define a node's properties in a way that
        bypasses any subclasses' "__init__" methods. Since the class
        constructors are the public interface, certain internal/private
        attributes cannot be to be configured using the normal instantiation
        process. The "_configure" method is a backdoor that offers more
        control.

        Arguments:
        - args: Refer to Tag.__init__.
        - kwargs: Refer to Tag.__init__.

        Returns: An instance of the "cls" argument class.
        """
        obj = cls.__new__(cls)
        CharacterData.__init__(obj, *args, **kwargs)
        return obj


class Text(CharacterData):
    """
    Text extends CharacterData to implement context-aware HTML
    formatting and to override the "is_text" method so it returns True.
    """
    def __init__(self, text, *, parent=None):
        """
        Arguments:
        - text: Contents of the text node.
        - parent: When this is given, the newly created node will be appended
          to it via `parent.append_child`.
        """
        super().__init__(text)

        if parent:
            parent.append_child(self)

    @property
    def html(self):
        """
        Return an HTML representation of this node as a string.
        """
        if isinstance(self._html, (type(None), TaintedHTML)):
            if self._parent and self._parent.unescapable_raw_text_element:
                self._html = self._text
            else:
                self._html = html.escape(self._text, quote=False)

        return self._html

    def is_text(self):
        """
        Return True if this is a text node or False otherwise.
        """
        return True

    @property
    def text(self):
        """
        Return the text associated with this node.

        Returns (str)
        """
        return self._text

    @text.setter
    def text(self, value):
        """
        Set the text associated with this node.
        """
        if self._text == value:
            return

        if self._parent and self._parent.unescapable_raw_text_element:
            if self._container:
                before, after = self.siblings
                text = "".join(str(n) for n in before + (value, ) + after)
            else:
                # When a text node is initially created by
                # html_to_raw_text_element_nodes, it will not be in a
                # container.
                text = value

            if text_closes_element(self._parent._name, text):
                raise InvalidHierarchyError(
                    f"Text would close parent <{self._parent._name}> element"
                )

        self._html = None
        self._text = value

    @property
    def preformatted(self):
        """
        A boolean value indicating whether this node's text content should be
        treated as preformatted text.
        """
        if self._preformatted is None:
            if self._parent:
                self._preformatted = self._parent.preformatted
            else:
                self._preformatted = False

        return self._preformatted


class Comment(CharacterData):
    """
    Comment extends CharacterData to implement HTML generation for comments and
    to override the "is_comment" method so it returns True.
    """
    def __init__(self, text, *, parent=None):
        """
        Arguments:
        - text: Contents of the comment node.
        - parent: When this is given, the newly created node will be appended
          to it via `parent.append_child`.
        """
        super().__init__(text)

        if parent:
            parent.append_child(self)

    def is_comment(self):
        """
        Return True if this is a comment node or False otherwise.
        """
        return True

    @property
    def html(self):
        """
        Return an HTML representation of this node as a string.
        """
        if isinstance(self._html, (type(None), TaintedHTML)):
            self._html = f"<!--{self._text}-->"

        return self._html

    @property
    def text(self):
        """
        Return the text associated with this node.
        """
        return self._text

    @text.setter
    def text(self, value):
        """
        Set the text associated with this node.
        """
        if self._text == value:
            return

        if "-->" in value:
            raise ValueError("Comment text cannot include '-->'")

        self._html = None
        self._text = value

    @property
    def preformatted(self):
        """
        A boolean value indicating whether this node should be treated as
        preformatted text.
        """
        return False


@contextlib.contextmanager
def elide_then_remove(content, *, remove=True):
    """
    This decorator temporarily elides the contents of text elements effectively
    making them invisible. It resolves problems with transformations that might
    otherwise leave the document in an invalid intermediate state. Consider a
    document composed of `["<script>", "</scri", "pt", "</script>"]` nodes.
    Calling `replace_with(">")` on the `"pt"` node might first insert the new
    character after `"pt"` causing the inner text to contain `"</script>"`
    which is not allowed in `<script>` elements. Clearing the text of the
    existing nodes first changes the tree to `["<script>", "", "",
    "</script>"]` preventing that from happening. If an exception is raised,
    the text is restored. Otherwise, the elided elements are removed if the
    "remove" argument is True.

    Arguments:
    - content: Either an individual Node or an iterable with multiple nodes.
      All nodes must be text nodes.
    - remove: When this is False, do not try to remove the elided nodes.

    Raises:
    - TypeError: One or more nodes are not text nodes.
    """
    nodes = [content] if isinstance(content, Node) else content
    original_texts = list()

    try:
        for node in nodes:
            if not isinstance(node, Text):
                raise TypeError(f"{node!r} is not a text node")

            original_texts.append(node._text)
            node._text = ""

        yield

        if remove:
            for node in nodes:
                node.remove()
    except Exception:
        for node, text in zip(nodes, original_texts):
            node._text = text

        raise


def normalize_attribute_name(name):
    """
    Validate and normalize an HTML attribute name.

    Arguments:
    - name

    Raises:
    - InvalidAttributeNameError: The name is not a valid HTML attribute name.
    """
    if not ATTRIBUTE_NAME_REGEX.match(name):
        raise InvalidAttributeNameError(
            f"{name!r} is not a valid HTML attribute name"
        )

    return name.lower()


def assert_valid_class_name(name):
    """
    Raise InvalidClassNameError if the name is not a valid HTML class
    name.

    Arguments:
    - name

    Raises:
    - InvalidClassNameError
    """
    # Per <https://html.spec.whatwg.org/multipage/dom.html#classes>, anything
    # that isn't a space or NUL byte is acceptable in a class name.
    try:
        if "\000" in name or name.strip() != name or len(name.split()) != 1:
            raise Exception
    except Exception:
        raise InvalidClassNameError(f"{name!r} is not a valid HTML class name")


def normalize_element_name(name):
    """
    Validate and normalize an HTML element name.

    Arguments:
    - name

    Raises:
    - InvalidElementNameError: The name is not a valid HTML element name.
    """
    if not ELEMENT_NAME_REGEX.match(name):
        raise InvalidElementNameError(f"{name!r} is not a valid element name")

    return name.lower()


def text_closes_element(name, text):
    """
    Determine whether the text would cause a particular element to be closed if
    the text was found in a child node.

    Arguments:
    - name: Name of the parent element.
    - text: Text to search for a closing tag.

    Returns: True if the text contains a closing tag for the specified element
    and False otherwise.
    """
    name = normalize_element_name(name)

    if name not in UNESCAPABLE_RAW_TEXT_ELEMENTS or not text:
        return False

    for closed_name in PARTIAL_CLOSING_TAG_REGEX.findall(text.lower()):
        if name == closed_name:
            return True

    return False


def traverse(nodes, *, text=False, impalpable_spaces=False, comments=False,
  doctypes=True, elements=True, recurse=True):
    """
    Iterate over a sequence of nodes. The various keyword arguments can be used
    to limit which types of nodes are returned.

    Arguments:
    - nodes (Sequence[Node]): List of nodes to traverse.
    - text (bool): When this is True, yield text nodes.
    - impalpable_spaces (bool): When this is True, yield empty text nodes and
      text nodes composed of impalpable whitespace.
    - comments (bool): When this is True, yield comment nodes.
    - doctypes (bool): When this is True, yield nodes for document type tags.
    - elements (bool): When this is True, yield nodes for HTML elements.
    - recurse (bool): When this is True, all children of matching nodes will
      also be checked for matches. Otherwise, the search continues with the
      node following the match.

    Yields (Generator[Node, None, None]): Node objects.
    """
    if not nodes:
        return

    types = tuple()

    if text:
        types += (Text, )
    else:
        # Set impalpable_spaces to True to bypass expensive logic used to
        # determine which spaces are palpable since palpability is irrelevant
        # when ignoring text nodes.
        impalpable_spaces = True

    if doctypes:
        types += (DocumentType, )

    if elements:
        types += (Element, )

    if comments:
        types += (Comment, )

    backlog = list()
    in_block = nodes[0]._parent and nodes[0]._parent.block_level_element
    cull = in_block

    # A while loop with a numeric index is used to simplify skipping nodes for
    # non-recursive traversals.
    index = 0

    while index < len(nodes):
        node = nodes[index]

        # Whitespace is presumed impalpable if it's a direct descendant of a
        # <head> element or if it's adjacent to the opening or closing tag of a
        # block-level element. This logic is probably all kinds of wrong, but
        # it seems to do an adequate job of mimicking the behavior of popular
        # web browsers.
        if impalpable_spaces or node.preformatted:
            if isinstance(node, types) and not getattr(node, "_end_tag", None):
                yield node
        elif comments and isinstance(node, Comment):
            backlog.append(node)
        elif not text or not isinstance(node, Text):
            if node.block_level_element:
                if node.void or not node._end_tag:
                    cull = True

                if comments:
                    yield from (node for node in backlog if isinstance(node, Comment))
            else:
                yield from backlog

            del backlog[:]

            if isinstance(node, types) and not getattr(node, "_end_tag", None):
                yield node
        # Although "\v" and "\f" are whitespace, the CSSWG says they should be
        # rendered as visible glyphs which makes them palpable.
        elif (not node._text.isspace() or "\v" in node._text or
          "\f" in node._text):
            yield from backlog
            yield node
            del backlog[:]
            cull = False
        elif not cull and (not node._parent or node._parent._name != "head"):
            backlog.append(node)

        if recurse or not node._pair or node._end_tag:
            index += 1
        else:
            index = nodes.index(node._pair, index)

    yield from (node for node in backlog if not in_block or isinstance(node, Comment))


def unroll(node_or_nodes):
    """
    Get all of the subnodes that compose each of the Node objects in the
    content iterable. If a node appears in the expanded list multiple times,
    the last entry takes precedence. As the nodes are being unrolled, their
    parent nodes are cleared so they can be reparanted by "insert_adjacent".
    The "cleanup_old_parents" function should be used to either rollback the
    nodes to their original parents or to cleanup the references to the old
    parents once they are no longer needed.

    Arguments:
    - node_or_nodes: Either a single Node object or an iterable containing the
      nodes that need to be unrolled.

    Returns: A list of nodes.
    """
    if isinstance(node_or_nodes, Document):
        return node_or_nodes._children
    elif isinstance(node_or_nodes, Node):
        nodes = [node_or_nodes]
    else:
        nodes = node_or_nodes

    expansion = list()
    reparent = set()

    for node in nodes:
        if not isinstance(node, Node):
            raise TypeError(f"{node!r} is not a Node object")

        if node._container is not None:
            start, end = node._edges

            if isinstance(node, Document):
                subnodes = node._container[start + 1:end]
            else:
                subnodes = node._container[start:end + 1]
                reparent.add(node)
        elif node._can_have_children():
            # This should be unreachable as long as the library users don't
            # muck around with private functions and private properties.
            raise AssertionError(f"Cannot unroll orphaned node: {node!r}")
        else:
            subnodes = [node]

        for subnode in subnodes:
            try:
                expansion.remove(subnode)
            except ValueError:
                pass  # Node is not a duplicate.

            expansion.append(subnode)

    for node in reparent:
        node._old_parent = node._parent
        node._set_parent(None)

    return expansion


def cleanup_old_parents(nodes, *, rollback):
    """
    Clean up Nodes' "_old_parent" attributes created by the "unroll" function.

    Arguments:
    - nodes: A list of unrolled Nodes.
    - rollback: This should be True if the operation using the unrolled nodes
      succeeded and False otherwise. This determines whether a Node's previous
      "parent" attribute is restored or if the "_old_parent" attribute is
      simply deleted.
    """
    for node in nodes:
        if not hasattr(node, "_old_parent"):
            continue

        if rollback:
            node._set_parent(node._old_parent)

        del node._old_parent


def html_to_comment_node(source, parent):
    """
    Convert HTML representing a comment to a node.

    Arguments:
    - source: HTML source code.
    - parent: Comment's parent element.

    Returns: A comment node.
    """
    return Comment._configure(source[4:-3], parent=parent, source=source)


def parse_attributes(tag):
    """
    Return a dictionary representing the attributes in an HTML tag.

    Arguments:
    - tag: HTML source code. This may be a full tag or a string consisting of
      just the attributes without the tag name or the closing "<" and ">".

    Returns: A dictionary mapping tags to their values. Boolean attributes such
    as "async" in `<script async src="example.js">` are mapped to True while
    all other attributes are mapped to strings representing their value. The
    dictionary entries will be sorted based on order of appearance in the tag.
    """
    end_of_previous_match = 0
    attributes = dict()
    bracketed = tag.startswith("<")

    if bracketed:
        parts = tag[1:-1].split(maxsplit=1)

        if len(parts) == 1:
            return attributes

        _, tag = parts

    for match in ATTRIBUTE_IN_TAG_REGEX.finditer(tag):
        start, end = match.span(1)
        _, end_of_attribute_value = match.span(2)

        if end_of_attribute_value != -1:
            end = end_of_attribute_value

        skipped = tag[end_of_previous_match:start]

        if skipped and not skipped.isspace():
            raise ParsingError(f"Unable to parse {skipped!r} as an attribute")

        attrname, value = match.groups()

        if value is None:
            value = True
        elif value.startswith(("'", '"')):
            value = html.unescape(value[1:-1])
        else:
            html.unescape(value)

        if attrname in attributes:
            raise DuplicateAttributeError(
                f"Tag has multiple definitions for {attrname!r} attribute"
            )

        attributes[attrname] = value
        end_of_previous_match = end

    unparsed = tag[end_of_previous_match:].lstrip()

    if unparsed and (not bracketed or unparsed.lstrip() != "/"):
        raise ParsingError(f"Unable to parse {unparsed!r} as an attribute")

    return attributes


def html_to_raw_text_element_nodes(source, parent):
    """
    Convert HTML consisting of a raw text element's opening tag, inner text (if
    any) and its closing tag to nodes.

    Arguments:
    - source: HTML source code.
    - parent: Element's parent node.

    Yields: If the inner text is empty, this function yields the node for the
    opening tag then the closing tag. If there inner text is not empty, this
    function also yields the text node after the opening tag's node.
    """
    leftmost_gt = source.find(">")
    rightmost_lt = source.rfind("<")
    end_tag = source[rightmost_lt:]
    name = end_tag.strip("</>").strip().lower()

    if name == "textarea" and source[leftmost_gt + 1] == "\n":
        leftmost_gt += 1

    start_tag = source[:leftmost_gt + 1]
    text = source[leftmost_gt + 1:rightmost_lt]

    if isinstance(source, TaintedHTML):
        start_tag = TaintedHTML(start_tag)
        end_tag = TaintedHTML(end_tag)
        text_source = TaintedHTML(text)
    else:
        text_source = text

    node = Element._configure(
        name,
        attributes=parse_attributes(start_tag),
        parent=parent,
        source=start_tag,
        pair=(
            Element._configure(
                name,
                end_tag=True,
                source=end_tag,
                parent=parent,
            )
        )
    )

    yield node

    if text:
        if name in ESCAPABLE_RAW_TEXT_ELEMENTS:
            text = html.unescape(text)

        yield Text._configure(text, parent=node, source=text_source)

    yield node._pair


def html_to_tag_node(source, parent):
    """
    Convert HTML representing an opening, closing tag or void element to a
    node.

    Arguments:
    - source: HTML source code.
    - parent: Element's parent node.

    Returns: If the inner text is empty, this function returns the node for the
    opening tag then the closing tag. If there inner text is not empty, this
    function also yields the text node after the opening tag's node.
    """
    end_tag = source.startswith("</")
    self_closing = source.endswith("/>")
    parts = source[1:-2 if source.endswith("\n") else -1].split(maxsplit=1)
    name, _ = parts if len(parts) == 2 else (parts[0], "")
    name = name.lower()

    if name.endswith("/"):
        name = name[:-1]

    cls = DocumentType if name == "!doctype" else Element

    if end_tag:
        name = name[1:]

        if name in VOID_ELEMENTS:
            raise ParsingError(
                f"Unexpected closing tag for <{name}> void element"
            )

        if parent is None:
            raise ParsingError(f"No complementary start tag for </{name}>")

        if parent._name != name:
            raise UnclosedElementError(f"Unclosed <{parent._name}> element")

        attributes = None
        pair = parent
        parent = parent._parent
    else:
        # Raw text elements should be matched by the raw_text_element capture
        # group in HTML_CHUNK_REGEX. If they are instead matched by the "tag"
        # capture group, that means the raw text element is not properly
        # closed.
        if name in RAW_TEXT_ELEMENTS:
            raise ParsingError(f"Unclosed <{name}> element")

        try:
            attributes = parse_attributes(source.strip())
        except Exception as error:
            raise ParsingError(f"Unable to parse attributes: {error}")

        pair = None

    return cls._configure(
        name,
        end_tag=end_tag,
        pair=pair,
        source=source,
        attributes=attributes,
        parent=parent,
        self_closing=self_closing,
    )


def html_to_text_node(source, parent):
    """
    Convert HTML representing text to a node.

    Arguments:
    - source: HTML source code.
    - parent: Text node's parent element.
    """
    # Literal NUL bytes are ignored in text nodes while HTML entities are
    # respected in Firefox and Chrome.
    source = source.replace("\000", "")
    return Text._configure(html.unescape(source), parent=parent, source=source)


def parse_html(content, tainted):
    """
    Iteratively parse HTML and yield individual Node objects.

    Arguments:
    - content: HTML source code.
    - tainted: Value indicating whether the HTML is tainted.

    Raises:
    - ParsingError: Some or all of the HTML could not be parsed or resulted in
      an invalid document (unpaired HTML tags, void elements that have both an
      opening and closing tag, etc.).

    Yields: Node objects.
    """
    # This is used to track whether there are gaps between regular expression
    # matches which indicates a parsing error. When an exception is raised,
    # this value is also used to determine the line number by counting the
    # newlines leading up to the character in question.
    end_of_previous_match = 0

    # The stack is a list of tuples of (a start tag node, tag line number) that
    # is used to determine which start tag nodes should be paired with closing
    # tag nodes.
    stack = list()

    try:
        match = None

        for match in HTML_CHUNK_REGEX.finditer(content):
            start, end = match.span()

            if end_of_previous_match != start:
                context_start = end_of_previous_match
                context_end = start + 8  # Include extra text for context.
                context = content[context_start:context_end]
                raise ParsingError(f"Unparsable fragment near {context!r}")

            parent = stack[-1][0] if stack else None
            source = match.group()

            if tainted:
                source = TaintedHTML(source)

            if match.lastgroup == "comment":
                yield html_to_comment_node(source, parent)

            elif match.lastgroup == "raw_text_element":
                yield from html_to_raw_text_element_nodes(source, parent)

            elif match.lastgroup == "tag":
                node = html_to_tag_node(source, parent)

                if not node.void and not node._self_closing:
                    if node._end_tag:
                        parent = node._parent
                        stack.pop()
                    else:
                        stack.append((node, start))

                yield node
                del node

            elif match.lastgroup == "text":
                yield html_to_text_node(source, parent)

            end_of_previous_match = end

        # If the stack isn't empty, there was at least one unclosed element.
        if stack:
            raise UnclosedElementError

    except ParsingError as error:
        if isinstance(error, UnclosedElementError):
            # Report unclosed tags starting from the innermost tag because it
            # will probably be easier for the user to figure out where its
            # misplaced companion should be.
            node, start = stack[-1]
            error.args = (f"Unclosed <{node._name}> element", )

        lineno = content.count("\n", 0, start) + 1
        line_start = content.rfind("\n", 0, start)
        offset = start - line_start
        error.args = (f"Line {lineno}, character {offset}: {error}", )
        raise

    if match is None:
        raise ParsingError(f"{content!r} does not contain valid HTML")


# All element list strings should be defined in their normalized forms.
for variable, value in tuple(locals().items()):
    if variable.endswith("_ELEMENTS"):
        for name in value:
            if normalize_element_name(name) != name:
                raise ValueError(
                    f"Element name {name!r} in {variable} is not normalized"
                )

HTML = Union[str, Node, Iterable[Node]]
del name, value, variable
