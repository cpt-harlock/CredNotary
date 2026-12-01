// SPDX-License-Identifier: GPL-2.0
/* Test object for tests/seal.sh: an unrelated BPF program that must still load under -S. */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

SEC("tp_btf/sys_enter")
int BPF_PROG(seal_benign, struct pt_regs *regs, long id)
{
	return 0;
}
