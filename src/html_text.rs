//! The readable text of an HTML email that has no text part.
//!
//! One pass from start to end: whatever has no end (a comment, a tag, a
//! `<style>`) runs to the end of the email, as in a browser, so no part is
//! searched twice. The result is still untrusted mail.

use std::collections::HashMap;

/// Elements whose content is not shown.
const HIDDEN: &[&str] = &["script", "style", "title", "iframe"];

/// Elements that have no content and no closing tag.
const VOID: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];

/// How many open elements are searched for one that ends without its tag.
const IMPLIED_END_DEPTH: usize = 16;

/// What browsers show for the character references 128 to 159.
const WINDOWS_1252: &str = "€\u{81}‚ƒ„…†‡ˆ‰Š‹Œ\u{8d}Ž\u{8f}\u{90}‘’“”•–—˜™š›œ\u{9d}žŸ";

/// The names of U+00A0 to U+00FF, in that order.
const LATIN_1: &str = "nbsp iexcl cent pound curren yen brvbar sect uml copy ordf laquo not shy \
    reg macr deg plusmn sup2 sup3 acute micro para middot cedil sup1 ordm raquo frac14 frac12 \
    frac34 iquest Agrave Aacute Acirc Atilde Auml Aring AElig Ccedil Egrave Eacute Ecirc Euml \
    Igrave Iacute Icirc Iuml ETH Ntilde Ograve Oacute Ocirc Otilde Ouml times Oslash Ugrave \
    Uacute Ucirc Uuml Yacute THORN szlig agrave aacute acirc atilde auml aring aelig ccedil \
    egrave eacute ecirc euml igrave iacute icirc iuml eth ntilde ograve oacute ocirc otilde ouml \
    divide oslash ugrave uacute ucirc uuml yacute thorn yuml";

// What stands between two pieces of text; the larger one wins.
const SPACE: usize = 1;
const LINE: usize = 2;
const BLANK_LINE: usize = 3;

pub fn html_to_text(html: &str) -> String {
    let mut text = Text::default();
    let mut rest = html;
    while let Some(at) = rest.find('<') {
        text.add(&rest[..at]);
        let Some(after) = markup(&rest[at..], &mut text) else {
            rest = "";
            break;
        };
        rest = after;
    }
    text.add(rest);
    text.end_link();
    text.out.truncate(text.out.trim_end().len());
    text.out
}

/// Handles what starts with the `<` at the beginning of `html` and returns what
/// follows it, or `None` when it has no end.
fn markup<'a>(html: &'a str, text: &mut Text) -> Option<&'a str> {
    if html.starts_with("<!--") {
        // `<!-->` is a whole comment, and a later `--!>` ends one as well.
        let mut at = 2;
        loop {
            at += html[at..].find("--")?;
            let end = &html[at + 2..];
            if let Some(after) = end.strip_prefix('>') {
                return Some(after);
            }
            if let Some(after) = end.strip_prefix("!>").filter(|_| at >= 4) {
                return Some(after);
            }
            at += 1;
        }
    }
    let inner = &html[1..];
    let (closing, inner) = inner
        .strip_prefix('/')
        .map_or((false, inner), |inner| (true, inner));
    if !inner.starts_with(|c: char| c.is_ascii_alphabetic()) {
        if closing || inner.starts_with(['!', '?']) {
            return inner.split_once('>').map(|(_, after)| after);
        }
        text.add("<");
        return Some(inner);
    }
    let (name, attributes) = inner.split_at(inner.find(ends_name)?);
    let name = name.to_ascii_lowercase();
    let wanted = match name.as_str() {
        "img" => "alt",
        "ol" => "start",
        "li" => "value",
        _ => "href",
    };
    let (value, hidden, after) = attribute(attributes, wanted)?;
    if closing {
        text.close(&name);
        return Some(after);
    }
    text.nest(&name, hidden);
    text.open(&name, value);
    if VOID.contains(&name.as_str()) {
        text.leave(&name);
    }
    if HIDDEN.contains(&name.as_str()) {
        return skip_to_end_of(&name, after);
    }
    Some(after)
}

const fn ends_name(c: char) -> bool {
    c.is_ascii_whitespace() || matches!(c, '/' | '>')
}

/// Reads a tag from behind its name: the value of the attribute `wanted`,
/// whether the tag hides its content, and what follows the tag.
fn attribute<'a>(mut tag: &'a str, wanted: &str) -> Option<(Option<&'a str>, bool, &'a str)> {
    let mut found = None;
    let mut hidden = false;
    loop {
        tag = tag.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '/');
        if let Some(after) = tag.strip_prefix('>') {
            return Some((found, hidden, after));
        }
        let (name, after) = tag.split_at(tag.find(|c| ends_name(c) || c == '=')?);
        tag = after.trim_ascii_start();
        hidden |= name.eq_ignore_ascii_case("hidden");
        let Some(value) = tag.strip_prefix('=') else {
            continue;
        };
        let value = value.trim_ascii_start();
        let (value, after) = match value.chars().next()? {
            quote @ ('"' | '\'') => value[1..].split_once(quote)?,
            _ => value.split_at(value.find(|c: char| c.is_ascii_whitespace() || c == '>')?),
        };
        tag = after;
        hidden |= name.eq_ignore_ascii_case("style") && hides(value);
        if found.is_none() && name.eq_ignore_ascii_case(wanted) {
            found = Some(value);
        }
    }
}

fn hides(style: &str) -> bool {
    let mut style = decode(style).to_ascii_lowercase();
    style.retain(|c| !c.is_whitespace());
    let (mut display, mut visibility) = ("", "");
    for (property, value) in style.split(';').filter_map(|part| part.split_once(':')) {
        let value = value.trim_end_matches("!important");
        match property {
            "display" => display = value,
            "visibility" => visibility = value,
            _ => {}
        }
    }
    display == "none" || visibility == "hidden"
}

fn skip_to_end_of<'a>(name: &str, mut html: &'a str) -> Option<&'a str> {
    loop {
        html = &html[html.find("</")?..];
        let is_end = html
            .get(2..2 + name.len())
            .is_some_and(|found| found.eq_ignore_ascii_case(name))
            && html[2 + name.len()..].starts_with(ends_name);
        if is_end {
            return Some(html);
        }
        html = &html[2..];
    }
}

#[derive(Default)]
struct Text {
    out: String,
    gap: usize,
    bullet: Option<String>,
    /// The number of the last item of each open list; bullet lists have none.
    lists: Vec<Option<i32>>,
    /// A raised text begins behind a digit.
    raised: bool,
    /// The open elements, and whether each hides its content.
    open: Vec<(String, bool)>,
    /// How many elements of each name are open.
    names: HashMap<String, usize>,
    /// How many open elements hide their content.
    hiding: usize,
    /// The end of `out` is marked as hidden.
    marked: bool,
    preformatted: bool,
    /// The target of the open link, and where its text starts in `out`.
    link: Option<(String, usize)>,
}

impl Text {
    fn add(&mut self, raw: &str) {
        for c in decode(raw).chars() {
            match c {
                '\u{ad}' | '\u{34f}' | '\u{200b}' | '\u{feff}' => {}
                // Joins nothing there: newsletters fill their preview line with it.
                '\u{200c}' if self.gap > 0 || self.out.is_empty() => {}
                '\n' | '\t' | ' ' if self.preformatted => self.push(c),
                c if c.is_whitespace() => self.separate(SPACE),
                c if c.is_control() => {}
                c => self.push(c),
            }
        }
    }

    fn push(&mut self, c: char) {
        // 10<sup>6</sup> is not 106, but 1<sup>st</sup> is 1st.
        let raised = std::mem::take(&mut self.raised);
        if raised && self.gap == 0 && (c.is_ascii_digit() || matches!(c, '+' | '-' | '−')) {
            self.out.push('^');
        }
        // Hidden text is marked on every line, and where visible text follows.
        let visible = !c.is_whitespace() && !matches!(c, '\u{200c}' | '\u{200d}');
        let hidden = self.hiding > 0;
        let new_line = self.gap >= LINE || self.out.is_empty() || self.out.ends_with('\n');
        if visible && self.marked && !hidden && !new_line {
            self.out.push_str(" [/hidden]");
            self.gap = self.gap.max(SPACE);
        }
        if !self.out.is_empty() {
            self.out.push_str(["", " ", "\n", "\n\n"][self.gap]);
        }
        self.gap = 0;
        if let Some(bullet) = self.bullet.take() {
            self.out.push_str(&bullet);
        }
        if visible {
            if hidden && (new_line || !self.marked) {
                self.out.push_str("[hidden] ");
            }
            self.marked = hidden;
        }
        self.out.push(c);
    }

    fn separate(&mut self, gap: usize) {
        self.gap = self.gap.max(gap);
    }

    fn open(&mut self, name: &str, value: Option<&str>) {
        match name {
            "br" => self.separate(if self.gap >= LINE { BLANK_LINE } else { LINE }),
            "td" | "th" => self.separate(SPACE),
            "img" => self.add(value.unwrap_or_default()),
            "a" => {
                self.end_link();
                self.link = value.and_then(target).map(|url| (url, self.out.len()));
            }
            "sup" => {
                self.raised = self.gap == 0 && self.out.ends_with(|c: char| c.is_ascii_digit());
            }
            _ => self.separate(gap_around(name)),
        }
        let number = value.and_then(|value| value.trim().parse::<i32>().ok());
        match name {
            "ol" => self.lists.push(Some(number.unwrap_or(1).saturating_sub(1))),
            "ul" => self.lists.push(None),
            "li" => {
                self.bullet = Some(match self.lists.last_mut() {
                    Some(Some(last)) => {
                        *last = number.unwrap_or_else(|| last.saturating_add(1));
                        format!("{last}. ")
                    }
                    _ => "- ".to_owned(),
                });
            }
            "pre" => self.preformatted = true,
            _ => {}
        }
    }

    /// Notes that an element opened. As in a browser, some end one that is
    /// still open: `<li>` the item before, any block a `<p>`.
    fn nest(&mut self, name: &str, hidden: bool) {
        let (ends, within): (&[&str], &[&str]) = match name {
            "li" => (&["li"], &["ul", "ol"]),
            "td" | "th" => (&["td", "th"], &["table"]),
            "tr" => (&["tr"], &["table"]),
            _ => (&[], &[]),
        };
        self.end_implied(&["p"], &["table", "td", "th"], gap_around(name) >= LINE);
        self.end_implied(ends, within, !ends.is_empty());
        self.open.push((name.to_owned(), hidden));
        *self.names.entry(name.to_owned()).or_default() += 1;
        self.hiding += usize::from(hidden);
    }

    fn end_implied(&mut self, ends: &[&str], within: &[&str], applies: bool) {
        if !applies {
            return;
        }
        let found = self
            .open
            .iter()
            .rev()
            .take(IMPLIED_END_DEPTH)
            .map(|(name, _)| name.as_str())
            .take_while(|name| !within.contains(name))
            .find(|name| ends.contains(name))
            .map(str::to_owned);
        if let Some(name) = found {
            self.leave(&name);
        }
    }

    /// Ends the last open element of that name and all in it. A closing tag
    /// without such an element means nothing.
    fn leave(&mut self, name: &str) {
        if self.names.get(name).is_none_or(|open| *open == 0) {
            return;
        }
        while let Some((open, hidden)) = self.open.pop() {
            self.hiding -= usize::from(hidden);
            if let Some(count) = self.names.get_mut(&open) {
                *count -= 1;
            }
            if open == name {
                return;
            }
        }
    }

    fn close(&mut self, name: &str) {
        match name {
            "a" => self.end_link(),
            "li" => self.bullet = None,
            "ol" | "ul" => {
                self.lists.pop();
            }
            "sup" => self.raised = false,
            "pre" => self.preformatted = false,
            _ => {}
        }
        self.leave(name);
        self.separate(gap_around(name));
    }

    /// Puts the target behind the text of the link, unless the text says it.
    fn end_link(&mut self) {
        let Some((url, start)) = self.link.take() else {
            return;
        };
        let shown = self.out[start..].trim();
        let address = url
            .split_once(':')
            .filter(|(scheme, _)| ["mailto", "tel"].contains(scheme))
            .map_or("", |(_, address)| address);
        if shown.is_empty() {
            self.push('(');
        } else if shown == url || shown == address {
            return;
        } else {
            self.out.push_str(" (");
        }
        self.out.push_str(&url);
        self.out.push(')');
    }
}

fn gap_around(name: &str) -> usize {
    match name {
        "p" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "blockquote" | "pre" | "hr" => BLANK_LINE,
        "div" | "table" | "tr" | "ul" | "ol" | "li" | "dl" | "dt" | "dd" | "section"
        | "article" | "header" | "footer" | "address" | "center" => LINE,
        _ => 0,
    }
}

/// A link target worth showing: no scripts, no embedded data, no anchors. Any
/// other is shown as written, since browsers open more than plain addresses.
fn target(raw: &str) -> Option<String> {
    let mut url = decode(raw);
    url.retain(|c| !c.is_whitespace() && !c.is_control());
    let scheme = url.split_once(':').map_or("", |(scheme, _)| scheme);
    let skipped = ["javascript", "data", "cid"]
        .iter()
        .any(|known| scheme.eq_ignore_ascii_case(known));
    (!skipped && !url.is_empty() && !url.starts_with('#')).then_some(url)
}

/// Replaces character references. An unknown one stays as it is.
fn decode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at + 1..];
        // No known reference is longer.
        let end = rest.bytes().take(10).position(|b| b == b';');
        if let Some((c, end)) = end.and_then(|end| Some((character(&rest[..end])?, end))) {
            out.push(c);
            rest = &rest[end + 1..];
        } else {
            out.push('&');
        }
    }
    out.push_str(rest);
    out
}

fn character(name: &str) -> Option<char> {
    if let Some(number) = name.strip_prefix('#') {
        let code = number
            .strip_prefix(['x', 'X'])
            .map_or_else(|| number.parse(), |hex| u32::from_str_radix(hex, 16));
        let code = code.ok()?;
        let windows = code
            .checked_sub(128)
            .and_then(|at| usize::try_from(at).ok());
        return windows
            .and_then(|at| WINDOWS_1252.chars().nth(at))
            .or_else(|| char::from_u32(code))
            .filter(|c| c.is_whitespace() || !c.is_control());
    }
    Some(match name {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        "ndash" => '–',
        "mdash" => '—',
        "hellip" => '…',
        "lsquo" => '‘',
        "rsquo" => '’',
        "sbquo" => '‚',
        "ldquo" => '“',
        "rdquo" => '”',
        "bdquo" => '„',
        "bull" => '•',
        "euro" => '€',
        "trade" => '™',
        "colon" => ':',
        "Tab" => '\t',
        "NewLine" => '\n',
        "Scaron" => 'Š',
        "scaron" => 'š',
        "Zcaron" => 'Ž',
        "zcaron" => 'ž',
        "OElig" => 'Œ',
        "oelig" => 'œ',
        "larr" => '←',
        "rarr" => '→',
        "check" => '✓',
        "minus" => '−',
        "le" => '≤',
        "ge" => '≥',
        "ensp" => '\u{2002}',
        "emsp" => '\u{2003}',
        "thinsp" => '\u{2009}',
        "zwnj" => '\u{200c}',
        "zwj" => '\u{200d}',
        _ => {
            let place = LATIN_1.split(' ').position(|known| known == name)?;
            char::from_u32(0xa0 + u32::try_from(place).ok()?)?
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shows_the_text_and_the_targets_of_links() {
        for (html, text) in [
            (
                "<!DOCTYPE html><html><head><title>T</title><STYLE>p > a { color: red }</STYLE>\
                 <!-- hidden <p>x</p> --></head><body>\n <p>Hello&nbsp;<b>Bo</b>b,</p>\n\
                 <p>see <a class=x href=\"https://x.test/a?b=1&amp;c=2\">the\n plan</a>.</p>\
                 <script>if (a</b) alert('</p>')</script ></body></html>",
                "Hello Bob,\n\nsee the plan (https://x.test/a?b=1&c=2).",
            ),
            (
                "one<br>two<br/><br>three<div>four</div><div>five</div>",
                "one\ntwo\n\nthree\nfour\nfive",
            ),
            (
                "<table><tr><td>Tea</td><td>5&euro;</td></tr><tr><td>Caf&eacute;</td></tr></table>",
                "Tea 5€\nCafé",
            ),
            ("<ul><li>a</li><li></li></ul>b", "- a\nb"),
            (
                "<ol><li>a<ul><li>b</li></ul></li><li>c</li></ol><ol start=5><li>d<li value=9>e</ol><li>f",
                "1. a\n- b\n2. c\n5. d\n9. e\n- f",
            ),
            ("<pre>a\n  b</pre>c", "a\n  b\n\nc"),
            (
                "$19<sup>99</sup>, 10<sup>-6</sup>, 1<sup>st</sup>, m<sup>2</sup>, 1<sup></sup>2",
                "$19^99, 10^-6, 1st, m2, 12",
            ),
            ("A<!-- x --!>B<!-- y -->C<!-->D<!--->E", "ABCDE"),
            (
                "It&#146;s 5&#128; &#x96; &scaron;&rarr;&#129;",
                "It’s 5€ – š→&#129;",
            ),
            // Browsers open the first address, not the one the text names.
            (
                "<a href=\"//evil.test/x\">https://bank.test</a> <a href=\"https&colon;//evil.test\">a</a> \
                 <a href=\"ht&Tab;tps://evil.test\">b</a> <a href=\"http&#58//evil.test\">c</a> \
                 <a href=\"evil:bank.test\">bank.test</a>",
                "https://bank.test (//evil.test/x) a (https://evil.test) b (https://evil.test) \
                 c (http&#58//evil.test) bank.test (evil:bank.test)",
            ),
            (
                "<div style=\"font-size:0; Display : NONE\"><div></div><b>x</b> y</div><p>z</p>",
                "[hidden] x y\n\nz",
            ),
            (
                "<div style='display:none'><p>a</p></b><p>b</p><pre>c\nd</pre></div><p>e</p>",
                "[hidden] a\n\n[hidden] b\n\n[hidden] c\n[hidden] d\n\ne",
            ),
            (
                "Hi<span hidden>&zwnj;</span> you<span hidden> x</span>, <b>z</b><img hidden alt=i>",
                "Hi\u{200c} you [hidden] x [/hidden] , z[hidden] i",
            ),
            (
                "<a href=http://x.test style='-webkit-backface-visibility:hidden'>a</a> \
                 <b style='display:none;display:block'>b</b>",
                "a (http://x.test) b",
            ),
            (
                "<table><col style=display:none><tr><td>a<td hidden>b<td>c</table>",
                "a [hidden] b [/hidden] c",
            ),
            (
                "<p hidden>a<p>b<ul><li hidden>c<ul><li>d</ul><li>e</ul>",
                "[hidden] a\n\nb\n- [hidden] c\n- [hidden] d\n- e",
            ),
            (
                "50<sup>%</sup> 9<sup>*</sup><ol start=0><li>a<li>b</ol>A<!--!>x-->B",
                "50% 9*\n0. a\n1. b\nAB",
            ),
            ("<p hidden> </p>a<img style=display:none>b", "ab"),
            (
                "<a href='https://x.test/'>https://x.test/</a> <a href=mailto:a@x.test>a@x.test</a>",
                "https://x.test/ a@x.test",
            ),
            (
                "<a href=\"https://x.test\"><img src=l.png alt=\"Logo\"></a> <a href=\"https://y.test\"><img></a>",
                "Logo (https://x.test) (https://y.test)",
            ),
            (
                "<a href=\"javascript:alert(1)\">go</a> <a href=\"#top\">up</a>",
                "go up",
            ),
            ("<a title=\"a>b\" href=http://x.test>x", "x (http://x.test)"),
            (
                "a < b &amp;lt; c &bogus; & d &#8364;&#x41;&#0;",
                "a < b &lt; c &bogus; & d €A&#0;",
            ),
            (
                "<!--[if mso]><p>x</p><![endif]--><![if !mso]>shown<![endif]>",
                "shown",
            ),
            (
                "Hi&zwnj;&nbsp;&zwnj;&#847;&nbsp;&#8203;</div>",
                "Hi\u{200c}",
            ),
        ] {
            assert_eq!(html_to_text(html), text, "{html}");
        }
    }

    #[test]
    fn a_cut_off_email_shows_no_markup() {
        for html in [
            "text<style>.a { color: red }",
            "text<!-- note",
            "text<a href=\"https://x.te",
            "text<a href",
            "text<p",
            "text</",
            "text<script>1</scr",
        ] {
            assert_eq!(html_to_text(html), "text", "{html}");
        }
        assert_eq!(html_to_text(""), "");
        assert_eq!(
            html_to_text("<é>ü&é;</styleé><style></é</style>ü"),
            "<é>ü&é;ü"
        );
    }

    /// Each of these takes minutes when a part is searched again and again.
    #[test]
    fn hostile_input_takes_linear_time() {
        let started = std::time::Instant::now();
        for part in [
            "<",
            "<!--",
            "<!",
            "</",
            "<a ",
            "<a href=",
            "<a href=\"",
            "<style>",
            "<style></style",
            "<style></style>",
            "<a href=http://x.test>",
            "<a b='c'",
            "&",
            "&#",
            "<li>",
            "<pre>\n",
            "&zwnj;",
            "<br>",
            "<p>",
            "=",
            "</a>",
            "<!-->",
            "<!--->",
            "-",
            "<ol><li>",
            "<div hidden>",
            "<b hidden>x<br>",
            "<b><li></li>",
            "<b></i>",
            "<p><b><td>",
            "9<sup>",
        ] {
            let html = part.repeat(256 * 1024 / part.len());
            html_to_text(&html);
            html_to_text(&format!("<a {html}"));
            html_to_text(&format!("<style>{html}"));
            html_to_text(&format!("{}{html}", "<b>".repeat(50_000)));
        }
        // Ten seconds alone, more on a busy computer; minutes if one is not linear.
        assert!(started.elapsed().as_secs() < 120, "{:?}", started.elapsed());
    }
}
