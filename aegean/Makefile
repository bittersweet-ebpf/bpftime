# Build the aegean userspace trampoline and Table 3 policy.
RUNTIME ?= $(abspath ../../../runtime)
BUILD   ?= $(abspath build)
CC      ?= gcc
CFLAGS  ?= -O3 -g -Wall -Wextra -fPIC -I$(RUNTIME)/include

.PHONY: all clean

all: $(BUILD)/libaegean_hook_user.so $(BUILD)/libaegean_bench_policy.so

$(BUILD)/libaegean_hook_user.so: $(RUNTIME)/hook/user/user_tramp.c $(RUNTIME)/include/hooks/user.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -shared -o $@ $(RUNTIME)/hook/user/user_tramp.c -ldl

$(BUILD)/libaegean_bench_policy.so: policy.c $(RUNTIME)/include/hooks/user.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -shared -o $@ policy.c

clean:
	rm -rf $(BUILD)
