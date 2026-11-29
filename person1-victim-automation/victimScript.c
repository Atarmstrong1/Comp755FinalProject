
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <time.h>

#define TARGET_SIZE 4096
#define ITERATIONS 5000

int main(int argc, char *argv[])
{

    // Check which mode was selected
    if (argc != 2 ||
        (strcmp(argv[1], "active") != 0 &&
         strcmp(argv[1], "idle") != 0)) {
        printf("Usage: %s active|idle\n", argv[0]);
        return 1;
    }

    int active = strcmp(argv[1], "active") == 0;

    // Open the shared target file
    int fd = open("victim/shared_target.bin", O_RDONLY);

    if (fd == -1) {
        perror("Error opening target");
        return 1;
    }

    // Map the file into memory
    void *mapping = mmap(
        NULL,
        TARGET_SIZE,
        PROT_READ,
        MAP_SHARED,
        fd,
        0
    );

    close(fd);

    if (mapping == MAP_FAILED) {
        perror("mmap failed");
        return 1;
    }

    volatile unsigned char *target = mapping;
    unsigned long accesses = 0;

    printf("Victim started in %s mode\n", argv[1]);

    // Sleep for 1 millisecond between iterations
    struct timespec delay = {0, 1000000};

    for (int i = 0; i < ITERATIONS; i++) {

        if (active) {
            unsigned char value = target[0];
            (void)value;
            accesses++;
        }

        nanosleep(&delay, NULL);
    }

    printf("Total memory accesses: %lu\n", accesses);

    munmap(mapping, TARGET_SIZE);

    return 0;
}
