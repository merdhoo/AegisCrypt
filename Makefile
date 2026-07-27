# ==============================================================================
#  Makefile for AegisCrypt
# ==============================================================================

CC       := gcc
CFLAGS   := -Wall -Wextra -std=c11 -O2
LDLIBS   := -lssl -lcrypto
TARGET   := aegiscrypt
SRC      := main.c

.PHONY: all clean run-example

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRC) $(LDLIBS)

clean:
	rm -f $(TARGET) *.o *.aeg

# Quick smoke test: encrypts and decrypts this very Makefile as a demo.
run-example: $(TARGET)
	./$(TARGET) enc Makefile /tmp/demo.aeg "demo-passphrase"
	./$(TARGET) dec /tmp/demo.aeg /tmp/demo.out "demo-passphrase"
	diff Makefile /tmp/demo.out && echo "Round-trip OK"
