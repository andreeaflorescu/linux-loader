#![no_main]
use libfuzzer_sys::fuzz_target;
use arbitrary::Arbitrary;
use linux_loader::cmdline::Cmdline;
use std::convert::TryFrom;

#[derive(Debug, Clone, Arbitrary)]
struct Input {
    str: String,
    capacity: usize,
}

fuzz_target!(|data: Input| {
    if let Ok(cmdline) = Cmdline::try_from((data.capacity, data.str)) {
        cmdline.as_str();
    }
});
