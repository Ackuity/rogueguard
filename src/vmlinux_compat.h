#ifndef ROGUEGUARD_VMLINUX_COMPAT_H
#define ROGUEGUARD_VMLINUX_COMPAT_H

/*
 * bpftool BTF dumps from some kernels (Azure Linux / ACR build hosts) emit
 * duplicate enum bpf_map_type and suffix later constants. HASH keeps its
 * original name; RINGBUF often becomes BPF_MAP_TYPE_RINGBUF___2 and the
 * unsuffixed identifier is missing.
 */
#ifndef BPF_MAP_TYPE_RINGBUF
# if defined(BPF_MAP_TYPE_RINGBUF___2)
#  define BPF_MAP_TYPE_RINGBUF BPF_MAP_TYPE_RINGBUF___2
# elif defined(BPF_MAP_TYPE_RINGBUF___1)
#  define BPF_MAP_TYPE_RINGBUF BPF_MAP_TYPE_RINGBUF___1
# else
#  define BPF_MAP_TYPE_RINGBUF 27
# endif
#endif

#endif /* ROGUEGUARD_VMLINUX_COMPAT_H */
