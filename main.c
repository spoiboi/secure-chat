#include <stdio.h>

int main(int argc, char *argv[]) {
    printf("Hello from a C Linux CLI!\n");
    
    if (argc > 1) {
        printf("Arguments received:\n");
        for (int i = 1; i < argc; i++) {
            printf("  [%d]: %s\n", i, argv[i]);
        }
    } else {
        printf("No arguments passed. Try passing one next time!\n");
    }
    
    return 0;
}
