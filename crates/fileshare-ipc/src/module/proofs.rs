//! What's proven of the rules above, for everything a module can ask and be:
//! see `formal/README.md`. `cargo kani -p fileshare-ipc` checks them.
//!
//! Lengths are gone through one by one: the prover is slow at open ones.

use super::*;
use std::mem::forget;

/// Any text that's `len` long.
fn text(len: usize) -> String {
    let any = |_| {
        let c: u8 = kani::any();
        kani::assume(c.is_ascii());
        c
    };
    // All of it is ASCII.
    unsafe { String::from_utf8_unchecked((0..len).map(any).collect()) }
}

/// Any `n` of `all`: some more than once.
fn some<T: Copy, const N: usize>(all: [T; N], n: usize) -> Vec<T> {
    let one = |_| {
        let i: usize = kani::any();
        kani::assume(i < N);
        all[i]
    };
    (0..n).map(one).collect()
}

fn module(id: String, needs: Vec<Need>, uses: Option<String>) -> Manifest {
    let uses = uses.map(|id| Uses {
        id,
        from: None,
        version: None,
        optional: false,
    });
    Manifest {
        id,
        kind: Kind::Service,
        name: String::new(),
        version: String::new(),
        description: String::new(),
        homepage: None,
        interface: INTERFACE,
        capabilities: Vec::new(),
        direct: false,
        needs,
        service: None,
        uses: uses.into_iter().collect(),
    }
}

/// Whatever a module can do and is allowed, and whatever a function asks for:
/// it's there only for a module with one of the permissions it wants. Naming
/// the modules it uses is as good as the permission for all modules, and as no
/// other.
fn uses_only_what_it_is_allowed(needs: usize, capabilities: usize, names: bool) {
    let needs = some(Need::ALL, needs);
    let mut m = module(String::new(), needs, names.then(String::new));
    m.capabilities = some(Capability::ALL, capabilities);
    for wants in 0..=2 {
        let mut f = function(some([Of::Module, Of::Fileshare], 1)[0], "", "", "", "");
        f.needs = some(Need::ALL, wants).leak();
        f.capabilities = some(Capability::ALL, wants).leak();
        if m.may_use(&f) {
            assert!(f.of != Of::Module);
            let named = f.needs == [Need::Modules] && names;
            let allowed = f.needs.iter().any(|need| m.needs.contains(need));
            assert!(f.needs.is_empty() || allowed || named);
            let can = f.capabilities.iter().any(|c| m.capabilities.contains(c));
            assert!(f.capabilities.is_empty() || can);
            // It's not that nothing is ever allowed.
            kani::cover!(wants > 0);
        }
    }
    forget(m);
}

#[kani::proof]
#[kani::unwind(12)]
fn a_module_uses_only_what_it_is_allowed() {
    uses_only_what_it_is_allowed(10, 11, false);
}

#[kani::proof]
#[kani::unwind(12)]
fn a_module_that_names_others_uses_only_what_it_is_allowed() {
    uses_only_what_it_is_allowed(10, 11, true);
}

#[kani::proof]
#[kani::unwind(12)]
fn a_module_that_is_allowed_nothing_uses_nothing_that_asks() {
    uses_only_what_it_is_allowed(0, 11, false);
    uses_only_what_it_is_allowed(0, 11, true);
}

/// No module signs, connects or is reached as another one, and it calls only
/// those it named or was allowed.
#[kani::proof]
#[kani::unwind(18)]
fn a_module_acts_only_in_its_own_name() {
    for (own, other) in [(2, 2), (2, 3), (3, 2), (3, 3)] {
        let m = module(text(own), some(Need::ALL, 1), Some(text(other)));
        let id = text(other);
        for method in [SIGN, LINK, REACHABLE] {
            assert!(!m.may_name(method, None));
            assert_eq!(m.may_name(method, Some(&id)), id == m.id);
        }
        let may_call = m.uses[0].id == id || m.needs[0] == Need::Modules;
        assert_eq!(m.may_name(CALL, Some(&id)), may_call);
        forget((m, id));
    }
}

/// What's signed for a module says which module and what data, in one way
/// only: so it's never what's signed for another module or for other data. Nor
/// is it anything FileShare signs itself, which all starts otherwise.
#[kani::proof]
#[kani::unwind(33)]
fn what_a_module_signs_is_its_own() {
    const START: &[u8] = b"fileshare module\0";
    for len in [2, 3, 31, 32] {
        let (id, data) = (text(len), text(8));
        // Ids have letters, digits and dashes only (`package::id`).
        for c in id.bytes() {
            kani::assume(c != 0);
        }
        let all = signed(&id, data.as_bytes());
        assert_eq!(&all[..START.len()], START);
        let rest = &all[START.len()..];
        assert!(rest.iter().position(|b| *b == 0) == Some(len));
        assert_eq!(&rest[..len], id.as_bytes());
        assert_eq!(&rest[len + 1..], data.as_bytes());
        forget((id, data, all));
    }
    for ours in [&b"fileshare v2 "[..], b"fileshare relay "] {
        assert!(!START.starts_with(ours));
    }
}

/// Of all versions there can be, those run that this FileShare has all of,
/// and none that it no longer supports.
#[kani::proof]
fn only_versions_it_understands_run() {
    let v = Version(kani::any(), kani::any());
    let older = v.0 >= OLDEST && v.0 < INTERFACE.0;
    let this = v.0 == INTERFACE.0 && v.1 <= INTERFACE.1;
    assert_eq!(v.refused().is_none(), older || this);
}
