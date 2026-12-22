// Process-group lifetime fixture. The leader exits normally; a worker waits
// for the test to close stdin, then the entire process exits normally.
#include <pthread.h>
#include <unistd.h>

static void *wait_for_eof(void *arg) {
    (void)arg;
    char byte;
    while (read(STDIN_FILENO, &byte, 1) > 0) {}
    return NULL;
}

int main(void) {
    pthread_t worker;
    if (pthread_create(&worker, NULL, wait_for_eof, NULL) != 0) return 1;
    pthread_exit(NULL);
}
