//! A small XML tree for reading SOAP responses, matched by local name so namespace prefixes, which
//! vary from camera to camera, don't matter.

use quick_xml::events::Event;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Element {
    /// The local name, without its prefix.
    pub name: String,
    /// Attributes by local name.
    pub attrs: Vec<(String, String)>,
    pub children: Vec<Element>,
    /// The text directly inside this element, with surrounding whitespace trimmed.
    pub text: String,
}

#[derive(Debug, thiserror::Error)]
#[error("invalid XML: {0}")]
pub struct Error(String);

impl Element {
    pub fn parse(text: &str) -> Result<Element, Error> {
        let mut reader = quick_xml::Reader::from_str(text);
        let mut stack: Vec<Element> = vec![Element::default()];
        loop {
            match reader.read_event().map_err(|e| Error(e.to_string()))? {
                Event::Start(start) => stack.push(element(&start)?),
                Event::Empty(start) => {
                    let el = element(&start)?;
                    push_child(&mut stack, el)?;
                }
                Event::End(_) => {
                    let mut el = stack
                        .pop()
                        .ok_or_else(|| Error("unbalanced end tag".into()))?;
                    el.text = el.text.trim().to_string();
                    push_child(&mut stack, el)?;
                }
                Event::Text(t) => append_text(&mut stack, &t.xml10_content()),
                Event::CData(t) => append_text(&mut stack, &t.xml10_content()),
                Event::GeneralRef(r) => {
                    let c = r.resolve_char_ref().map_err(|e| Error(e.to_string()))?;
                    match c {
                        Some(c) => append_text(&mut stack, c.encode_utf8(&mut [0; 4])),
                        None => {
                            let name: &str = r.as_ref();
                            let s = quick_xml::escape::resolve_predefined_entity(name)
                                .ok_or_else(|| Error(format!("unknown entity &{name};")))?;
                            append_text(&mut stack, s);
                        }
                    }
                }
                Event::Eof => break,
                _ => {}
            }
        }
        let mut root = stack.pop().ok_or_else(|| Error("empty document".into()))?;
        if !stack.is_empty() {
            return Err(Error("unclosed element".into()));
        }
        root.children
            .pop()
            .filter(|_| root.children.is_empty())
            .ok_or_else(|| Error("expected exactly one root element".into()))
    }

    /// The first child named `name`.
    pub fn child(&self, name: &str) -> Option<&Element> {
        self.children.iter().find(|c| c.name == name)
    }

    /// Every child named `name`.
    pub fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Element> {
        self.children.iter().filter(move |c| c.name == name)
    }

    /// Follows a path of child names.
    pub fn path(&self, names: &[&str]) -> Option<&Element> {
        names.iter().try_fold(self, |el, n| el.child(n))
    }

    /// The first element named `name` anywhere below this one, depth first.
    pub fn find(&self, name: &str) -> Option<&Element> {
        self.children.iter().find_map(|c| {
            if c.name == name {
                Some(c)
            } else {
                c.find(name)
            }
        })
    }

    /// Every element named `name` anywhere below this one, depth first.
    pub fn find_all<'a>(&'a self, name: &str) -> Vec<&'a Element> {
        let mut out = Vec::new();
        self.collect(name, &mut out);
        out
    }

    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// The text of the first descendant named `name`.
    pub fn text_of(&self, name: &str) -> Option<&str> {
        self.find(name).map(|e| e.text.as_str())
    }

    fn collect<'a>(&'a self, name: &str, out: &mut Vec<&'a Element>) {
        for c in &self.children {
            if c.name == name {
                out.push(c);
            }
            c.collect(name, out);
        }
    }
}

/// Escapes text for inclusion in an XML document.
pub fn escape(s: &str) -> String {
    quick_xml::escape::escape(s).into_owned()
}

fn element(start: &quick_xml::events::BytesStart<'_>) -> Result<Element, Error> {
    let name = start.local_name().as_ref().to_string();
    let mut attrs = Vec::new();
    for a in start.attributes() {
        let a = a.map_err(|e| Error(e.to_string()))?;
        let key = a.key.local_name().as_ref().to_string();
        let value = a
            .normalized_value(quick_xml::XmlVersion::Implicit1_0)
            .map_err(|e| Error(e.to_string()))?
            .into_owned();
        attrs.push((key, value));
    }
    Ok(Element {
        name,
        attrs,
        ..Element::default()
    })
}

fn push_child(stack: &mut [Element], el: Element) -> Result<(), Error> {
    let parent = stack
        .last_mut()
        .ok_or_else(|| Error("unbalanced end tag".into()))?;
    parent.children.push(el);
    Ok(())
}

fn append_text(stack: &mut [Element], s: &str) {
    if let Some(el) = stack.last_mut() {
        el.text.push_str(s);
    }
}

#[cfg(test)]
mod tests {
    use googletest::prelude::*;

    use super::*;

    #[gtest]
    fn matches_by_local_name() -> Result<()> {
        let doc = Element::parse(
            r#"<?xml version="1.0"?>
            <env:Envelope xmlns:env="e" xmlns:tt="t">
              <env:Body>
                <tt:Item tt:Name="IsMotion" Value="true"/>
                <tt:Uri>rtsp://h/a?x=1&amp;y=2</tt:Uri>
              </env:Body>
            </env:Envelope>"#,
        )
        .or_fail()?;

        expect_that!(doc.name, eq("Envelope"));
        let item = doc.find("Item").or_fail()?;
        expect_that!(item.attr("Name"), some(eq("IsMotion")));
        expect_that!(item.attr("Value"), some(eq("true")));
        expect_that!(doc.text_of("Uri"), some(eq("rtsp://h/a?x=1&y=2")));
        expect_that!(
            doc.path(&["Body", "Uri"]).map(|e| e.text.as_str()),
            some(eq("rtsp://h/a?x=1&y=2"))
        );
        Ok(())
    }

    #[gtest]
    fn rejects_broken_documents() {
        expect_that!(Element::parse("<a><b></a>"), err(anything()));
        expect_that!(Element::parse(""), err(anything()));
    }
}
