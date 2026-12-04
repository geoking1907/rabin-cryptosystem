CC = gcc
CFLAGS = -O2 -Wall -Wextra -std=c11
DBGFLAGS = -O1 -g -Wall -Wextra -std=c11 -fsanitize=address,undefined

ifeq ($(OS),Windows_NT)
    TARGET = rabin.exe
    LDFLAGS = -lbcrypt
    RM = del /Q
else
    TARGET = rabin
    LDFLAGS =
    RM = rm -f
endif

OBJS = main.o rabin.o

.PHONY: all debug test clean

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDFLAGS)

%.o: %.c rabin.h
	$(CC) $(CFLAGS) -c $< -o $@

debug: main.c rabin.c rabin.h
	$(CC) $(DBGFLAGS) -o $(TARGET) main.c rabin.c $(LDFLAGS)

test: $(TARGET)
	./$(TARGET) genkey test_pub.key test_priv.key
	head -c 65539 /dev/urandom > test_in.bin
	./$(TARGET) enc test_pub.key test_in.bin test_out.bin
	./$(TARGET) dec test_priv.key test_out.bin test_dec.bin
	cmp test_in.bin test_dec.bin
	./$(TARGET) hexenc test_pub.key test_in.bin test_out.hex
	./$(TARGET) hexdec test_priv.key test_out.hex test_dec_hex.bin
	cmp test_in.bin test_dec_hex.bin
	$(RM) test_pub.key test_priv.key test_in.bin test_out.bin test_dec.bin test_out.hex test_dec_hex.bin

clean:
	$(RM) $(OBJS) $(TARGET)
