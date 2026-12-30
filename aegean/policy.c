/* Native aegean policy for the bpftime uprobe microbenchmark.
 *
 * Each callback matches the corresponding eBPF program in
 * benchmark/uprobe/uprobe.bpf.c: empty uprobe/uretprobe, 1000x user
 * memory copy, and 1000x array/hash map update/lookup/delete.
 */
#define _GNU_SOURCE

#include <sched.h>
#include <stdint.h>
#include <string.h>

#include "hooks/user.h"

#define NOPS		1000
#define MAP_MAX		1024
#define MAX_CPU		512

static volatile uint64_t sink;

struct hash_slot {
	uint32_t key;
	uint64_t val;
	uint8_t  used;
};

static uint64_t array_map[MAP_MAX];
static uint8_t  array_used[MAP_MAX];
static struct hash_slot hash_map[MAP_MAX];

static uint64_t pcpu_array[MAX_CPU][MAP_MAX];
static uint8_t  pcpu_array_used[MAX_CPU][MAP_MAX];
static struct hash_slot pcpu_hash[MAX_CPU][MAP_MAX];

static int cpu_id(void)
{
	int cpu = sched_getcpu();

	if (cpu < 0 || cpu >= MAX_CPU)
		return 0;
	return cpu;
}

static uint32_t hash_idx(uint32_t key)
{
	return (key * 2654435761u) & (MAP_MAX - 1);
}

static void hash_update(struct hash_slot *map, uint32_t key, uint64_t val)
{
	uint32_t i = hash_idx(key);
	uint32_t n;

	for (n = 0; n < MAP_MAX; n++) {
		struct hash_slot *s = &map[(i + n) & (MAP_MAX - 1)];

		if (!s->used || s->key == key) {
			s->used = 1;
			s->key = key;
			s->val = val;
			return;
		}
	}
}

static uint64_t hash_lookup(struct hash_slot *map, uint32_t key)
{
	uint32_t i = hash_idx(key);
	uint32_t n;

	for (n = 0; n < MAP_MAX; n++) {
		struct hash_slot *s = &map[(i + n) & (MAP_MAX - 1)];

		if (!s->used)
			return 0;
		if (s->key == key)
			return s->val;
	}
	return 0;
}

static void hash_delete(struct hash_slot *map, uint32_t key)
{
	uint32_t i = hash_idx(key);
	uint32_t n;

	for (n = 0; n < MAP_MAX; n++) {
		struct hash_slot *s = &map[(i + n) & (MAP_MAX - 1)];

		if (!s->used)
			return;
		if (s->key == key) {
			s->used = 0;
			return;
		}
	}
}

static void on_uprobe(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
		      uint64_t a4, uint64_t a5)
{
	(void)a0;
	(void)a1;
	(void)a2;
	(void)a3;
	(void)a4;
	(void)a5;
}

static void on_uretprobe(uint64_t ret)
{
	sink += ret;
}

static void on_read(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
		    uint64_t a4, uint64_t a5)
{
	char buffer[5];
	const char *src = (const char *)(uintptr_t)a0;
	int i;

	(void)a1;
	(void)a2;
	(void)a3;
	(void)a4;
	(void)a5;
	for (i = 0; i < NOPS; i++) {
		memcpy(buffer, src, sizeof(buffer));
		/* Keep the 1000-op batch; memcpy of a fixed source is otherwise hoisted. */
		__asm__ __volatile__("" : "+r"(src) : : "memory");
		sink += (unsigned char)buffer[1];
	}
}

static void on_write(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
		     uint64_t a4, uint64_t a5)
{
	char buffer[5] = "text";
	char *dst = (char *)(uintptr_t)a0;
	int i;

	(void)a1;
	(void)a2;
	(void)a3;
	(void)a4;
	(void)a5;
	for (i = 0; i < NOPS; i++) {
		memcpy(dst, buffer, sizeof(buffer));
		__asm__ __volatile__("" : "+r"(dst) : : "memory");
	}
}

static void on_array_update(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
			    uint64_t a4, uint64_t a5)
{
	int i;

	(void)a0;
	(void)a1;
	(void)a2;
	(void)a3;
	(void)a4;
	(void)a5;
	for (i = 0; i < NOPS; i++) {
		array_map[i] = (uint64_t)i;
		array_used[i] = 1;
	}
}

static void on_array_lookup(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
			    uint64_t a4, uint64_t a5)
{
	int i;

	(void)a0;
	(void)a1;
	(void)a2;
	(void)a3;
	(void)a4;
	(void)a5;
	for (i = 0; i < NOPS; i++)
		sink += array_used[i] ? array_map[i] : 0;
}

static void on_array_delete(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
			    uint64_t a4, uint64_t a5)
{
	int i;

	(void)a0;
	(void)a1;
	(void)a2;
	(void)a3;
	(void)a4;
	(void)a5;
	for (i = 0; i < NOPS; i++)
		array_used[i] = 0;
}

static void on_hash_update(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
			   uint64_t a4, uint64_t a5)
{
	int i;

	(void)a0;
	(void)a1;
	(void)a2;
	(void)a3;
	(void)a4;
	(void)a5;
	for (i = 0; i < NOPS; i++)
		hash_update(hash_map, (uint32_t)i, (uint64_t)i);
}

static void on_hash_lookup(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
			   uint64_t a4, uint64_t a5)
{
	int i;

	(void)a0;
	(void)a1;
	(void)a2;
	(void)a3;
	(void)a4;
	(void)a5;
	for (i = 0; i < NOPS; i++)
		sink += hash_lookup(hash_map, (uint32_t)i);
}

static void on_hash_delete(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
			   uint64_t a4, uint64_t a5)
{
	int i;

	(void)a0;
	(void)a1;
	(void)a2;
	(void)a3;
	(void)a4;
	(void)a5;
	for (i = 0; i < NOPS; i++)
		hash_delete(hash_map, (uint32_t)i);
}

static void on_pcpu_array_update(uint64_t a0, uint64_t a1, uint64_t a2,
				 uint64_t a3, uint64_t a4, uint64_t a5)
{
	int cpu = cpu_id();
	int i;

	(void)a0;
	(void)a1;
	(void)a2;
	(void)a3;
	(void)a4;
	(void)a5;
	for (i = 0; i < NOPS; i++) {
		pcpu_array[cpu][i] = (uint64_t)i;
		pcpu_array_used[cpu][i] = 1;
	}
}

static void on_pcpu_array_lookup(uint64_t a0, uint64_t a1, uint64_t a2,
				 uint64_t a3, uint64_t a4, uint64_t a5)
{
	int cpu = cpu_id();
	int i;

	(void)a0;
	(void)a1;
	(void)a2;
	(void)a3;
	(void)a4;
	(void)a5;
	for (i = 0; i < NOPS; i++)
		sink += pcpu_array_used[cpu][i] ? pcpu_array[cpu][i] : 0;
}

static void on_pcpu_array_delete(uint64_t a0, uint64_t a1, uint64_t a2,
				 uint64_t a3, uint64_t a4, uint64_t a5)
{
	int cpu = cpu_id();
	int i;

	(void)a0;
	(void)a1;
	(void)a2;
	(void)a3;
	(void)a4;
	(void)a5;
	for (i = 0; i < NOPS; i++)
		pcpu_array_used[cpu][i] = 0;
}

static void on_pcpu_hash_update(uint64_t a0, uint64_t a1, uint64_t a2,
				uint64_t a3, uint64_t a4, uint64_t a5)
{
	int cpu = cpu_id();
	int i;

	(void)a0;
	(void)a1;
	(void)a2;
	(void)a3;
	(void)a4;
	(void)a5;
	for (i = 0; i < NOPS; i++)
		hash_update(pcpu_hash[cpu], (uint32_t)i, (uint64_t)i);
}

static void on_pcpu_hash_lookup(uint64_t a0, uint64_t a1, uint64_t a2,
				uint64_t a3, uint64_t a4, uint64_t a5)
{
	int cpu = cpu_id();
	int i;

	(void)a0;
	(void)a1;
	(void)a2;
	(void)a3;
	(void)a4;
	(void)a5;
	for (i = 0; i < NOPS; i++)
		sink += hash_lookup(pcpu_hash[cpu], (uint32_t)i);
}

static void on_pcpu_hash_delete(uint64_t a0, uint64_t a1, uint64_t a2,
				uint64_t a3, uint64_t a4, uint64_t a5)
{
	int cpu = cpu_id();
	int i;

	(void)a0;
	(void)a1;
	(void)a2;
	(void)a3;
	(void)a4;
	(void)a5;
	for (i = 0; i < NOPS; i++)
		hash_delete(pcpu_hash[cpu], (uint32_t)i);
}

static const struct aegean_user_probe probes[] = {
	{ .symbol = "__bench_uprobe", .on_entry = on_uprobe },
	{ .symbol = "__bench_uretprobe", .on_exit = on_uretprobe },
	{
		.symbol = "__bench_uprobe_uretprobe",
		.on_entry = on_uprobe,
		.on_exit = on_uretprobe,
	},
	{ .symbol = "__bench_read", .on_entry = on_read },
	{ .symbol = "__bench_write", .on_entry = on_write },
	{ .symbol = "__bench_array_map_update", .on_entry = on_array_update },
	{ .symbol = "__bench_array_map_lookup", .on_entry = on_array_lookup },
	{ .symbol = "__bench_array_map_delete", .on_entry = on_array_delete },
	{ .symbol = "__bench_hash_map_update", .on_entry = on_hash_update },
	{ .symbol = "__bench_hash_map_lookup", .on_entry = on_hash_lookup },
	{ .symbol = "__bench_hash_map_delete", .on_entry = on_hash_delete },
	{
		.symbol = "__bench_per_cpu_array_map_update",
		.on_entry = on_pcpu_array_update,
	},
	{
		.symbol = "__bench_per_cpu_array_map_lookup",
		.on_entry = on_pcpu_array_lookup,
	},
	{
		.symbol = "__bench_per_cpu_array_map_delete",
		.on_entry = on_pcpu_array_delete,
	},
	{
		.symbol = "__bench_per_cpu_hash_map_update",
		.on_entry = on_pcpu_hash_update,
	},
	{
		.symbol = "__bench_per_cpu_hash_map_lookup",
		.on_entry = on_pcpu_hash_lookup,
	},
	{
		.symbol = "__bench_per_cpu_hash_map_delete",
		.on_entry = on_pcpu_hash_delete,
	},
};

const struct aegean_user_policy aegean_user_policy = {
	.name = "bpftime_table3",
	.shm_name = NULL,
	.on_init = NULL,
	.on_fini = NULL,
	.probes = probes,
	.nr_probes = sizeof(probes) / sizeof(probes[0]),
};
