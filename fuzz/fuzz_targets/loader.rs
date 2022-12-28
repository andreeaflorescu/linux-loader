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
use std::io::Cursor;
use vm_memory::{bitmap::AtomicBitmap, GuestAddress};

type GuestMemoryMmap = vm_memory::GuestMemoryMmap<AtomicBitmap>;

const MEM_SIZE: usize = 256 * 1024 * 1024;
// From 'arch::x86_64::layout::HIGH_RAM_START'
const HIGH_RAM_START: GuestAddress = GuestAddress(0x100000);

fuzz_target!(|bytes| {
    let mut image = Vec::new();
    image.extend_from_slice(bytes);

    let guest_memory = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), MEM_SIZE)]).unwrap();
    linux_loader::loader::elf::Elf::load(
        &guest_memory,
        None,
        &mut Cursor::new(&image),
        Some(HIGH_RAM_START),
    )
    .ok();
});
