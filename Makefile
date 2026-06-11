# savemntdmp
#
# Build against the ps5-payload-sdk.
#
#   export PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk
#   make
#
# Produces savemntdmp.elf, loadable with elfldr / ps5debug-NG.
# Licensed GPL-3 to match the SDK.

PS5_HOST ?= ps5
PS5_PORT ?= 9021

ifdef PS5_PAYLOAD_SDK
    include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
else
    $(error PS5_PAYLOAD_SDK is undefined)
endif

ELF := savemntdmp.elf

# -lSceNotification is not required: sceKernelSendNotificationRequest lives in
# libkernel which is linked by default.
CFLAGS := -Wall -g

all: $(ELF)

$(ELF): main.c
	$(CC) $(CFLAGS) -o $@ $^

clean:
	rm -f $(ELF)

# Send to the console via the SDK deployer (elfldr listening on PS5_PORT).
test: $(ELF)
	$(PS5_DEPLOY) -h $(PS5_HOST) -p $(PS5_PORT) $^
