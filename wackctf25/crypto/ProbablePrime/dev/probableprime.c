// probableprime.c
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <gmp.h>

char default_name[] = "Prime";
gmp_randstate_t st;
mpz_t k;


typedef struct{
    char* name;
    int reserved;
    mpz_t prime;
    char description[48];
} prime_t;

typedef struct{
    char name[10];
} prime_name_t;

static void clear_stdin(void){
    int c;
    while ((c = getchar()) != '\n' && c != EOF) {}
}


/* same helpers as your original */
int init(void){
    setbuf(stdout, NULL);

    // Init LCG with 2^1024 modulus
    mpz_t a; 
    mpz_init_set_str(a, "6364136223846793005", 10); // odd multiplier
    gmp_randinit_lc_2exp(st, a, 1, 1024);
    mpz_init(k);            // Initialize N
    // gmp_randinit_default(st);
    mpz_clear(a);

    unsigned char buf[128];
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) { perror("open urandom"); return 1; }
    ssize_t got = read(fd, buf, sizeof buf);
    if (got != (ssize_t)sizeof buf) { perror("read urandom"); return 1; }
    close(fd);

    mpz_t seed; mpz_init(seed);
    mpz_import(seed, sizeof buf, 1, 1, 0, 0, buf);   // big-endian bytes -> mpz
    gmp_randseed(st, seed);
    mpz_clear(seed);

    // Draw a 1024-bit random number and print in hex
    mpz_t r; mpz_init(r);
    for (int i = 0; i < 17; i++) {
        mpz_urandomb(r, st, 64);
    }
    mpz_urandomb(k, st, 25);

    return 0;
}

static void win(void) {
    char flag[100] = {0};
    FILE *fd = fopen("flag.txt", "r");
    if (fd) {
        fgets(flag, sizeof flag, fd);
        fclose(fd);
    }
    puts(flag);
    exit(0);
}


static int prime_checker(const mpz_t n){
    if (mpz_cmp_ui(n, 1) <= 0) return 0;
    if (mpz_cmp_ui(n, 3) <= 0) return 1;
    if (mpz_cmp_ui(n, 5) < 0) return 0;
    if (mpz_even_p(n)) return 0;

    mpz_t d, tmp;
    mpz_inits(d, tmp, NULL);
    mpz_sub_ui(d, n, 1);

    unsigned long s = 0;
    while (mpz_even_p(d)) {
        mpz_divexact_ui(d, d, 2);
        ++s;
    }

    // RNG state for picking a in [2, n-3]
    // Seed: combine time + rand() to mirror your srand(time(NULL));

    for (int i = 6; i--> 0; ) {
        mpz_t a, range, x, y;
        mpz_inits(a, x, range, y, NULL);

        mpz_sub_ui(range, n, 4);
        mpz_urandomm(a, st, k);
        mpz_mod(a, a, range);
        mpz_add_ui(a, a, 2);

        mpz_powm(x, a, d, n);

        for (unsigned long j = 0; j < s; ++j) {
            mpz_powm_ui(y, x, 2, n);

            int y_is_1 = (mpz_cmp_ui(y, 1) == 0);
            int x_is_1 = (mpz_cmp_ui(x, 1) == 0);
            mpz_sub_ui(tmp, n, 1);
            int x_is_nminus1 = (mpz_cmp(x, tmp) == 0);

            if (y_is_1 && !x_is_1 && !x_is_nminus1) {
                mpz_clears(a, range, x, y, NULL);
                mpz_clears(d, tmp, NULL);
                return 0;
            }
            mpz_set(x, y);
        }
        if (mpz_cmp_ui(y, 1) != 0) {
            mpz_clears(a, range, x, y, NULL);
            mpz_clears(d, tmp, NULL);
            return 0;
        }

        mpz_clears(a, range, x, y, NULL);
    }

    mpz_clears(d, tmp, NULL);
    return 1;
}

int main(void){
    if (init() != 0) exit(-1);
    prime_t database[30] = {0};
    prime_name_t names[30] = {0};
    for (int i = 0; i < 30; ++i) {
        mpz_init(database[i].prime);
    }
    size_t prime_counter = 0;
    puts("Welcome to the wack prime database");
    puts("Sadly we just lost all our primes, so we need help adding some new primes");

    mpz_t p, f1, f2, prod, q, r;
    mpz_inits(p, f1, f2, prod, q, r, NULL);

    for (;;) {
        puts("What do you want to do?");
        puts("1 Add a prime");
        puts("2 Edit a primename or description");
        puts("3 Showcase a prime");
        puts("4 Factor a prime");
        int menu_option;
        printf("> ");
        if (scanf("%d", &menu_option) != 1 || menu_option < 1 || menu_option > 4) {
            clear_stdin();
            printf("Invalid input.\n");
            continue;
        }
        clear_stdin();
        switch (menu_option) {
        case 1:
            sleep(3);
            puts("Do you want to name it?");
            puts("0 No");
            puts("1 Yes");
            printf("> ");
            int input_name;
            if (scanf("%d", &input_name) != 1) {
                clear_stdin();
                printf("Invalid input.\n");
                break;
            }
            clear_stdin();
            if (!input_name){
                database[prime_counter].name = default_name;
            } else{
                printf("Name: ");
                if (fgets(names[prime_counter].name, 10, stdin) != NULL) {
                    names[prime_counter].name[strcspn(names[prime_counter].name, "\n")] = '\0';
                    database[prime_counter].name = names[prime_counter].name;
                } else {
                    printf("Error reading input.\n");
                    break;
                }
            }
            printf("Your prime: ");
            if (gmp_scanf("%Zd", p) != 1){
                clear_stdin();
                break;
            };
            clear_stdin();

            if (!prime_checker(p)){
                puts("That is not a prime");
                break;
            }
            mpz_set(database[prime_counter].prime, p);
            printf("Description: ");
            if (fgets(database[prime_counter].description, 58, stdin) != NULL) {
                database[prime_counter].description[strcspn(database[prime_counter].description, "\0")] = '\n';
            } else {
                printf("Error reading input.\n");
                break;
            }
            prime_counter++;
            prime_counter %= 30;
            break;
        case 2:
            puts("Which prime do you want to edit?");
            printf("> ");
            size_t prime_number;
            if (scanf("%zu", &prime_number) != 1) {
                clear_stdin();
                printf("Invalid input.\n");
                break;
            }
            clear_stdin();
            if (prime_number >= 30){
                puts("That is not allowed");
                break;
            }
            puts("What do you want to edit?");
            puts("1 Name");
            puts("2 Description");
            puts("3 Both");
            int edit_choice;
            printf("> ");
            if (scanf("%d", &edit_choice) != 1 || edit_choice < 1 || edit_choice > 3) {
                clear_stdin();
                printf("Invalid input.\n");
                break;
            }
            clear_stdin();
            if (edit_choice & 0b01){
                printf("Name: ");
                if (fgets(names[prime_number].name, 10, stdin) != NULL) {
                    names[prime_number].name[strcspn(names[prime_number].name, "\n")] = '\0';
                    database[prime_number].name = names[prime_number].name;
                } else {
                    printf("Error reading input.\n");
                    break;
                }
            }
            if (edit_choice & 0b10){
                printf("Description: ");
                if (fgets(database[prime_number].description, 58, stdin) != NULL) {
                    database[prime_number].description[strcspn(database[prime_number].description, "\n")] = '\0';
                } else {
                    printf("Error reading input.\n");
                    break;
                }
            }
            break;
        case 3:
            puts("Which prime do you want to showcase?");
            printf("> ");
            size_t prime_number_showcase;
            if (scanf("%zu", &prime_number_showcase) != 1) {
                clear_stdin();
                printf("Invalid input.\n");
                break;;
            }
            clear_stdin();
            if (prime_number_showcase >= 30){
                puts("That is not allowed");
                break;
            }
            puts("What do you want to showcase?");
            puts("1 Name and prime");
            puts("2 Description and prime");
            puts("3 Everything");
            int showcase_choice;
            printf("> ");
            if (scanf("%d", &showcase_choice) != 1 || showcase_choice < 1 || showcase_choice > 3) {
                clear_stdin();
                printf("Invalid input.\n");
                break;
            }
            clear_stdin();
            if (showcase_choice & 0b01){
                printf("%s: ", database[prime_number_showcase].name);
            }
            gmp_printf("%Zd\n", database[prime_number_showcase].prime);
            if (showcase_choice & 0b10){
                printf("Description: %s\n", database[prime_number_showcase].description);
            }
            break;
        case 4:
            puts("This is litterly impossibe, why do you even try");
            puts("Which prime do you want to factor?");
            printf("> ");
            size_t prime_number_factor;
            if (scanf("%zu", &prime_number_factor) != 1) {
                clear_stdin();
                printf("Invalid input.\n");
                break;
            }
            clear_stdin();
            if (prime_number_factor >= prime_counter){
                puts("The database does not have that many primes");
                break;
            }
            printf("Factor 1: ");
            if (gmp_scanf("%Zd", f1) != 1) {
                clear_stdin();
                break;
            }
            clear_stdin();
            printf("Factor 2: ");
            if (gmp_scanf("%Zd", f2) != 1) {
                clear_stdin();
                break;
            }
            clear_stdin();

            if (mpz_cmp_ui(f1, 1) == 0 || mpz_cmp_ui(f1, -1) == 0 || mpz_cmp_ui(f2, 1) == 0 || mpz_cmp_ui(f2, -1) == 0){
                puts("That is cheating");
                break;
            }

            mpz_mul(prod, f1, f2);
            if (mpz_cmp(prod, database[prime_number_factor].prime) == 0) {
                puts("How did you do that");
                win();
            }

            gmp_printf("f1 * f2 = %Zd\n", prod);
            break;
        }


    }

    mpz_clears(p, f1, f2, prod, q, r, NULL);
    return 0;
}

