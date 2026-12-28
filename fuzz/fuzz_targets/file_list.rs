#![no_main]

use fileshare_core::{engine::list::List, manifest::validate_rel_path};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let at = std::env::temp_dir().join(format!("fileshare-fuzz-{}", std::process::id()));
    let mut list = List::new(at.clone()).expect("a file");
    if list.add(data).is_ok() {
        let all = list
            .some(0..list.files(), 1 << 20)
            .expect("what was taken is there");
        let mut end = 0;
        for file in &all {
            assert!(validate_rel_path(&file.entry.path).is_ok());
            assert_eq!(file.start, end);
            end = file.bytes().end;
        }
        assert_eq!(end, list.bytes());
        // It can be sent on as it is.
        let mut again = List::new(at.with_extension("again")).expect("a file");
        again
            .add(&list.raw(0).unwrap().unwrap())
            .expect("it was taken before");
    }
});
