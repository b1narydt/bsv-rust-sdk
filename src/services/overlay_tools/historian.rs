//! Historian for traversing transaction ancestry chains.
//!
//! Translates the TS SDK Historian.ts. Builds chronological history by
//! recursively traversing input.source_transaction chains and interpreting
//! each transaction's outputs with a provided callback.

use std::collections::{HashMap, HashSet, VecDeque};

use crate::transaction::Transaction;

/// Default maximum number of cached transaction histories in [`Historian::with_cache`].
pub const DEFAULT_HISTORIAN_CACHE_CAPACITY: usize = 1_024;

/// Bounded FIFO cache for transaction ancestry histories.
struct BoundedHistorianCache<T> {
    entries: HashMap<String, Vec<T>>,
    order: VecDeque<String>,
    max_entries: usize,
}

impl<T: Clone> BoundedHistorianCache<T> {
    fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            max_entries: max_entries.max(1),
        }
    }

    fn get(&self, key: &str) -> Option<&Vec<T>> {
        self.entries.get(key)
    }

    fn insert(&mut self, key: String, value: Vec<T>) {
        if let Some(existing) = self.entries.get_mut(&key) {
            *existing = value;
            return;
        }
        while self.entries.len() >= self.max_entries {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, value);
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
        self.entries.shrink_to(0);
        self.order.shrink_to(0);
    }
}

/// Interpreter function type: given a transaction and output index,
/// optionally returns a typed value for that output.
///
/// Return None to indicate this output does not contribute to history.
pub type InterpreterFn<T, C> =
    Box<dyn Fn(&Transaction, usize, Option<&C>) -> Option<T> + Send + Sync>;

/// Historian traverses transaction input ancestry chains and interprets
/// each output to build a chronological value history.
///
/// Generic parameters:
/// - T: The interpreted value type produced for matching outputs.
/// - C: Context type passed through to the interpreter.
pub struct Historian<T, C> {
    interpreter: InterpreterFn<T, C>,
    cache: Option<BoundedHistorianCache<T>>,
}

impl<T: Clone, C> Historian<T, C> {
    /// Create a new Historian with the given interpreter function.
    pub fn new(interpreter: InterpreterFn<T, C>) -> Self {
        Historian {
            interpreter,
            cache: None,
        }
    }

    /// Create a new Historian with bounded result caching enabled
    /// (default capacity [`DEFAULT_HISTORIAN_CACHE_CAPACITY`]).
    pub fn with_cache(interpreter: InterpreterFn<T, C>) -> Self {
        Self::with_cache_capacity(interpreter, DEFAULT_HISTORIAN_CACHE_CAPACITY)
    }

    /// Create a new Historian with bounded result caching capped at `max_entries`
    /// (minimum 1).
    pub fn with_cache_capacity(interpreter: InterpreterFn<T, C>, max_entries: usize) -> Self {
        Historian {
            interpreter,
            cache: Some(BoundedHistorianCache::new(max_entries)),
        }
    }

    /// Clear all cached histories and release backing capacity.
    pub fn clear_cache(&mut self) {
        if let Some(ref mut cache) = self.cache {
            cache.clear();
        }
    }

    /// Build a chronological history (oldest first) by traversing the
    /// transaction's input ancestry chain.
    ///
    /// Each transaction's outputs are passed to the interpreter. Non-None
    /// results are collected. The traversal follows input.source_transaction
    /// recursively (depth-first), visiting each transaction at most once.
    pub fn build_history(&mut self, start_tx: &Transaction, context: Option<&C>) -> Vec<T> {
        let cache_key = start_tx.id().unwrap_or_default();

        // Check cache.
        if let Some(ref cache) = self.cache {
            if let Some(cached) = cache.get(&cache_key) {
                return cached.clone();
            }
        }

        let mut history = Vec::new();
        let mut visited = HashSet::new();
        let txid_index = start_tx.source_transaction_index().unwrap_or_default();

        self.traverse(start_tx, context, &mut history, &mut visited, &txid_index);

        // History is collected in traversal order (depth-first from tip),
        // reverse to get chronological order (oldest first).
        history.reverse();

        // Cache the result.
        if let Some(ref mut cache) = self.cache {
            cache.insert(cache_key, history.clone());
        }

        history
    }

    fn traverse(
        &self,
        tx: &Transaction,
        context: Option<&C>,
        history: &mut Vec<T>,
        visited: &mut HashSet<String>,
        txid_index: &HashMap<String, &Transaction>,
    ) {
        let txid = tx.id().unwrap_or_default();
        if visited.contains(&txid) {
            return;
        }
        visited.insert(txid);
        let tx = txid_index
            .get(&tx.id().unwrap_or_default())
            .copied()
            .unwrap_or(tx);

        // Interpret outputs of this transaction.
        for output_index in 0..tx.outputs.len() {
            if let Some(value) = (self.interpreter)(tx, output_index, context) {
                history.push(value);
            }
        }

        // Recursively traverse input source transactions.
        for input in &tx.inputs {
            let source_tx = if let Some(source) = input.source_transaction.as_deref() {
                txid_index
                    .get(&source.id().unwrap_or_default())
                    .copied()
                    .unwrap_or(source)
            } else if let Some(source_txid) = input.source_txid.as_deref() {
                let Some(source) = txid_index.get(source_txid).copied() else {
                    continue;
                };
                source
            } else {
                continue;
            };
            self.traverse(source_tx, context, history, visited, txid_index);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::Transaction;

    #[test]
    fn test_empty_transaction_returns_empty_history() {
        let tx = Transaction::new();
        let mut historian: Historian<String, ()> = Historian::new(Box::new(|_tx, _idx, _ctx| None));
        let history = historian.build_history(&tx, None);
        assert!(history.is_empty());
    }

    #[test]
    fn test_interpreter_called_for_each_output() {
        use crate::transaction::TransactionOutput;

        let mut tx = Transaction::new();
        tx.outputs.push(TransactionOutput {
            satoshis: Some(100),
            ..Default::default()
        });
        tx.outputs.push(TransactionOutput {
            satoshis: Some(200),
            ..Default::default()
        });
        tx.outputs.push(TransactionOutput {
            satoshis: Some(300),
            ..Default::default()
        });

        let mut historian: Historian<u64, ()> =
            Historian::new(Box::new(|tx, idx, _ctx| tx.outputs[idx].satoshis));

        let history = historian.build_history(&tx, None);
        assert_eq!(history.len(), 3);
        // Reversed: 300, 200, 100
        assert_eq!(history, vec![300, 200, 100]);
    }

    #[test]
    fn test_caching_returns_same_result() {
        let tx = Transaction::new();
        let mut historian: Historian<String, ()> =
            Historian::with_cache(Box::new(|_tx, _idx, _ctx| None));
        let h1 = historian.build_history(&tx, None);
        let h2 = historian.build_history(&tx, None);
        assert_eq!(h1, h2);
    }

    #[test]
    fn test_bounded_cache_evicts_oldest_and_clears() {
        use crate::transaction::TransactionOutput;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let make_tx = |sats: u64| {
            let mut tx = Transaction::new();
            tx.outputs.push(TransactionOutput {
                satoshis: Some(sats),
                ..Default::default()
            });
            tx
        };

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);
        let mut historian: Historian<u64, ()> = Historian::with_cache_capacity(
            Box::new(move |tx, idx, _ctx| {
                calls_ref.fetch_add(1, Ordering::Relaxed);
                tx.outputs[idx].satoshis
            }),
            2,
        );

        let tx1 = make_tx(101);
        let tx2 = make_tx(202);
        let tx3 = make_tx(303);

        assert_eq!(historian.build_history(&tx1, None), vec![101]);
        assert_eq!(historian.build_history(&tx2, None), vec![202]);
        assert_eq!(calls.load(Ordering::Relaxed), 2);

        // Cache hits for tx1 and tx2 do not invoke interpreter.
        assert_eq!(historian.build_history(&tx1, None), vec![101]);
        assert_eq!(historian.build_history(&tx2, None), vec![202]);
        assert_eq!(calls.load(Ordering::Relaxed), 2);

        // Inserting tx3 evicts oldest (tx1); cache stays bounded at 2.
        assert_eq!(historian.build_history(&tx3, None), vec![303]);
        assert_eq!(calls.load(Ordering::Relaxed), 3);
        assert_eq!(historian.cache.as_ref().unwrap().entries.len(), 2);

        // tx2 is still cached, tx1 was evicted and recomputes.
        assert_eq!(historian.build_history(&tx2, None), vec![202]);
        assert_eq!(calls.load(Ordering::Relaxed), 3);
        assert_eq!(historian.build_history(&tx1, None), vec![101]);
        assert_eq!(calls.load(Ordering::Relaxed), 4);

        // clear_cache empties the cache so tx1 recomputes again.
        historian.clear_cache();
        assert!(historian.cache.as_ref().unwrap().entries.is_empty());
        assert_eq!(historian.build_history(&tx1, None), vec![101]);
        assert_eq!(calls.load(Ordering::Relaxed), 5);
    }
}
