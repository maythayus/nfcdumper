CC = arm-none-eabi-gcc
AS = arm-none-eabi-as
LD = arm-none-eabi-ld
OBJCOPY = arm-none-eabi-objcopy
SIZE = arm-none-eabi-size

CFLAGS = -mcpu=cortex-m0 -mthumb -Os -Wall -Wextra \
         -fno-builtin -ffunction-sections -fdata-sections \
         -nostdlib -nostartfiles
ASFLAGS = -mcpu=cortex-m0 -mthumb
LDFLAGS = -T linker.ld -nostdlib -nostartfiles \
          --gc-sections -Map=firmware.map

SRCS_C = main.c crypto1.c mifare.c
SRCS_S = startup.s
OBJS   = $(SRCS_C:.c=.o) $(SRCS_S:.s=.o)

TARGET = fw_custom

all: $(TARGET).bin size

$(TARGET).elf: $(OBJS)
	$(LD) $(LDFLAGS) -o $@ $^

$(TARGET).bin: $(TARGET).elf
	$(OBJCOPY) -O binary $< $@

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

%.o: %.s
	$(AS) $(ASFLAGS) -o $@ $<

size: $(TARGET).elf
	$(SIZE) $<

clean:
	rm -f *.o *.elf *.bin *.map

.PHONY: all clean size
