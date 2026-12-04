//! A step's environment the way BuildKit's LLB state keeps it
//! (`llb.EnvList`): setting a key again moves it to the end. That is why a
//! RUN's environment can be ordered differently from the image's `Env`,
//! where ENV replaces a key in place.

use std::sync::Arc;

use crate::dockerfile::shell::EnvGetter;

#[derive(Default, Clone, PartialEq, Eq, Debug)]
pub struct EnvList {
    /// Shared with clones until one of them changes: a clone made to look
    /// a name up (every instruction expands its words against one) costs
    /// nothing, where a copy of n entries per instruction is n squared.
    items: Arc<Vec<(String, String)>>,
    /// The bytes of the entries (`KEY=value`, each with its `=`).
    bytes: usize,
}

impl EnvList {
    /// The items to change, copied first if a clone still shares them:
    /// the copy counts against the conversion's total
    /// ([`crate::dockerfile::limits`]), checked at the next instruction.
    fn items_mut(&mut self) -> &mut Vec<(String, String)> {
        if Arc::strong_count(&self.items) > 1 {
            let _ = crate::dockerfile::limits::charge(self.bytes);
        }
        Arc::make_mut(&mut self.items)
    }

    pub fn delete(&mut self, key: &str) {
        let mut gone = 0;
        self.items_mut().retain(|(k, v)| {
            let keep = k != key;
            if !keep {
                gone += k.len() + v.len() + 1;
            }
            keep
        });
        self.bytes -= gone;
    }

    /// The size of the environment: its entries' bytes as `KEY=value`.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn add_or_replace(&mut self, key: &str, value: &str) {
        self.delete(key);
        self.bytes += key.len() + value.len() + 1;
        let items = Arc::make_mut(&mut self.items);
        items.push((key.to_string(), value.to_string()));
    }

    pub fn value(&self, key: &str) -> Option<&str> {
        self.items.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    pub fn to_array(&self) -> Vec<String> {
        self.items.iter().map(|(k, v)| format!("{k}={v}")).collect()
    }

    pub fn key_list(&self) -> Vec<String> {
        self.items.iter().map(|(k, _)| k.clone()).collect()
    }
}

impl EnvGetter for EnvList {
    fn get(&self, key: &str) -> Option<&str> {
        self.value(key)
    }

    fn keys(&self) -> Vec<&str> {
        self.items.iter().map(|(k, _)| k.as_str()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setting_again_moves_to_the_end() {
        let mut e = EnvList::default();
        e.add_or_replace("PATH", "/bin");
        e.add_or_replace("A", "1");
        e.add_or_replace("PATH", "/x");
        assert_eq!(e.to_array(), vec!["A=1", "PATH=/x"]);
        assert_eq!(e.value("PATH"), Some("/x"));
        e.delete("A");
        assert_eq!(e.key_list(), vec!["PATH"]);
    }
}
