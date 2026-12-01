// SPDX-License-Identifier: GPL-2.0
/*
 * Test object for tests/seal.sh: a BPF_MODIFY_RETURN program on a security_*()
 * function, which forces the return value to 0 (it would neutralise every
 * denial of a LSM program). A sealed CredNotary refuses to load it.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

SEC("fmod_ret/security_file_open")
int BPF_PROG(seal_fmodret, struct file *file)
{
	return 0;
}
