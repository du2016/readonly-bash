TARGET = readonly-bash
LIBS = -lm -lcap
CC = gcc
CFLAGS = -g -Wall -std=c99

.PHONY: default all clean install

default: $(TARGET)
all: default
install: default
	cp $(TARGET) /usr/local/bin/$(TARGET)
	chown root:root /usr/local/bin/$(TARGET)
	chmod u+s /usr/local/bin/$(TARGET)

OBJECTS = $(patsubst %.c, %.o, $(wildcard *.c))
HEADERS = $(wildcard *.h)

%.o: %.c $(HEADERS)
	$(CC) $(CFLAGS) -c $< -o $@

.PRECIOUS: $(TARGET) $(OBJECTS)

$(TARGET): $(OBJECTS)
	$(CC) $(OBJECTS) -Wall $(LIBS) -o $@

clean:
	-rm -f *.o
	-rm -f $(TARGET)
