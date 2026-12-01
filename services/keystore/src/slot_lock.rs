//! Trust-on-first-use ownership of app-key slots. Kept free of Xous types so it can be unit tested
//! on the host: `rustc --edition 2021 --test services/keystore/src/slot_lock.rs`.

/// Maps each app-key slot (relative index) to the PID that first touched it after boot.
pub struct SlotLock<P> {
    owners: Vec<Option<P>>,
}

impl<P: Copy + PartialEq> SlotLock<P> {
    pub fn new(slots: usize) -> Self { Self { owners: vec![None; slots] } }

    /// Claims `index` for `pid` if nobody owns it yet. `Err(Some(owner))` means another PID owns the
    /// slot; `Err(None)` means the sender has no PID or the index is out of range.
    pub fn check(&mut self, index: usize, pid: Option<P>) -> Result<(), Option<P>> {
        let (Some(pid), Some(owner)) = (pid, self.owners.get_mut(index)) else { return Err(None) };
        let owner = *owner.get_or_insert(pid);
        if owner == pid { Ok(()) } else { Err(Some(owner)) }
    }
}

#[cfg(test)]
mod tests {
    use super::SlotLock;

    #[test]
    fn first_toucher_owns_and_others_are_denied() {
        let mut lock = SlotLock::new(4);
        assert_eq!(lock.check(2, Some(7u8)), Ok(()), "first toucher becomes owner");
        assert_eq!(lock.check(2, Some(7)), Ok(()), "owner is allowed again");
        assert_eq!(lock.check(2, Some(9)), Err(Some(7)), "other PID is denied");
        assert_eq!(lock.check(2, Some(7)), Ok(()), "a denial does not change the owner");
    }

    #[test]
    fn slots_have_separate_owners() {
        let mut lock = SlotLock::new(4);
        assert_eq!(lock.check(0, Some(7u8)), Ok(()));
        assert_eq!(lock.check(1, Some(9)), Ok(()));
        assert_eq!(lock.check(0, Some(9)), Err(Some(7)));
        assert_eq!(lock.check(1, Some(7)), Err(Some(9)));
    }

    #[test]
    fn missing_pid_is_denied_and_claims_nothing() {
        let mut lock = SlotLock::new(4);
        assert_eq!(lock.check(3, None::<u8>), Err(None));
        assert_eq!(lock.check(3, Some(9)), Ok(()), "the slot is still free after a PID-less request");
    }

    #[test]
    fn out_of_range_index_is_denied() {
        let mut lock = SlotLock::new(4);
        assert_eq!(lock.check(4, Some(7u8)), Err(None));
        assert_eq!(lock.check(usize::MAX, Some(7)), Err(None));
    }
}
