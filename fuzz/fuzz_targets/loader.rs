// Copyright 2018 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
//
// Copyright © 2022 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

#![no_main]

use libfuzzer_sys::fuzz_target;
use linux_loader::loader::KernelLoader;
use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use vm_memory::{bitmap::AtomicBitmap, GuestAddress};

type GuestMemoryMmap = vm_memory::GuestMemoryMmap<AtomicBitmap>;

const MEM_SIZE: usize = 256 * 1024 * 1024;
// From 'arch::x86_64::layout::HIGH_RAM_START'
const HIGH_RAM_START: GuestAddress = GuestAddress(0x100000);

fuzz_target!(|bytes| {
    // Write the bytes to the file and force it to be closed so the bytes are flushed.
    // This also allows opening it again for writing.
    {
        let mut kernel_file: File = File::create("fuzz_load_kernel").unwrap();
        kernel_file.write_all(&bytes).unwrap();
    }
    let mut kernel_file = File::open("fuzz_load_kernel").unwrap();

    let guest_memory = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), MEM_SIZE)]).unwrap();
    linux_loader::loader::elf::Elf::load(
        &guest_memory,
        None,
        &mut kernel_file,
        Some(HIGH_RAM_START),
    )
    .ok();
});
