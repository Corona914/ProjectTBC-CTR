#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <time.h>
#include <string.h>

// =========================================================
// 0. FUNCIÓN DE UTILIDAD PARA VERIFICAR ARCHIVOS
// =========================================================

int file_exists(const char *filename) {
    FILE *f = fopen(filename, "r");
    if (f) {
        fclose(f);
        return 1;
    }
    return 0;
}

// =========================================================
// 1. FUNCIONES DE GENERACIÓN Y LECTURA DE MATERIAL (TBC)
// =========================================================

void generate_key_file(const char* filename){
    uint16_t K = rand() % 0x10000; 
    FILE* f = fopen(filename, "w");
    if (f) {
        fprintf(f, "%04X", K);
        fclose(f);
        printf("[+] %s generado correctamente.\n", filename);
    } else {
        printf("[-] ERROR: No se pudo crear %s.\n", filename);
    }
}

void generate_sboxes_files(const char* file_s){
    uint8_t S[256];
    for(int i = 0; i < 256; i++) S[i] = (uint8_t) i;

    // Algoritmo Fisher-Yates 
    for (int i = 255; i > 0; i--){
        int j = rand() % (i + 1);
        uint8_t temp = S[i];
        S[i] = S[j];
        S[j] = temp;
    }

    FILE* f = fopen(file_s, "w");
    if(f) {
        fprintf(f, "z   |");
        for (int i = 0; i < 256; i++) fprintf(f, " %02X |", i);
        fprintf(f, "\nS(z)|");
        for (int i = 0; i < 256; i++) fprintf(f, " %02X |", S[i]);
        fclose(f);
        printf("[+] %s generado correctamente.\n", file_s);
    } else {
        printf("[-] ERROR: No se pudo crear %s.\n", file_s);
    }
}

void generate_pbox_files(const char* file_p) {
    uint8_t P[8];
    for (int i = 0; i < 8; i++) P[i] = (uint8_t)i;

    // Algoritmo Fisher-Yates 
    for (int i = 7; i > 0; i--) {
        int j = rand() % (i + 1);
        uint8_t temp = P[i];
        P[i] = P[j];
        P[j] = temp;
    }

    FILE* f = fopen(file_p, "w");
    if (f) {
        for (int i = 0; i < 8; i++) fprintf(f, "%d ", P[i]);
        fclose(f);
        printf("[+] %s generado correctamente.\n", file_p);
    } else {
        printf("[-] ERROR: No se pudo crear %s.\n", file_p);
    }
}

uint16_t read_key(const char* filename) {
    FILE* f = fopen(filename, "r");
    if (!f) return 0;
    unsigned int k_val;
    fscanf(f, "%x", &k_val);
    fclose(f);
    return (uint16_t)k_val;
}

uint8_t* read_sbox(const char* filename) {
    FILE* f = fopen(filename, "r");
    if (!f) return NULL;
    uint8_t* S = (uint8_t*)malloc(256);
    char buffer[2048];
    while (fgets(buffer, sizeof(buffer), f)) {
        if (strncmp(buffer, "S(z)|", 5) == 0) {
            char* token = strtok(buffer, "|"); 
            for (int i = 0; i < 256; i++) {
                token = strtok(NULL, "|");
                if (token) S[i] = (uint8_t)strtol(token, NULL, 16);
            }
        }
    }
    fclose(f);
    return S;
}

void read_pbox(const char* filename, uint8_t P[8]) {
    FILE* f = fopen(filename, "r");
    if (f) {
        for (int i = 0; i < 8; i++) {
            int val;
            fscanf(f, "%d", &val);
            P[i] = (uint8_t)val;
        }
        fclose(f);
    }
}

// =========================================================
// 2. FUNCIONES AUXILIARES Y DE EXPANSIÓN DE CLAVE (TBC)
// =========================================================

uint8_t r(uint8_t w) {
    return ((w & 0xF0) >> 4) | ((w & 0x0F) << 4);
}

uint8_t apply_permutation(uint8_t s, const uint8_t P[8]) {
    uint8_t result = 0;
    for (int i = 0; i < 8; i++) {
        uint8_t bit = (s >> P[i]) & 1;
        result |= (bit << i);
    }
    return result;
}

void get_round_keys(uint16_t K, uint8_t* S, uint16_t round_keys[3]) {
    uint8_t w0 = (K >> 8) & 0xFF;
    uint8_t w1 = K & 0xFF;
    uint8_t r_w1 = r(w1);
    uint8_t w2 = w0 ^ 0x80 ^ S[r_w1];
    uint8_t w3 = w2 ^ w1;
    uint8_t r_w3 = r(w3);
    uint8_t w4 = w2 ^ 0x30 ^ S[r_w3];
    uint8_t w5 = w4 ^ w3;

    round_keys[0] = K; 
    round_keys[1] = (w2 << 8) | w3;        
    round_keys[2] = (w4 << 8) | w5;
}

// =========================================================
// 3. CIFRADOR DE BLOQUE "TINY BLOCK CIPHER"
// =========================================================

uint16_t tiny_encrypt(uint16_t M, uint16_t round_keys[3], uint8_t* S, const uint8_t P[8]){
    uint16_t C = M;
    for (int i = 0; i < 3; i++) {
        C = C ^ round_keys[i]; // XOR con Llave
        uint8_t c_high = (C >> 8) & 0xFF;
        uint8_t c_low = C & 0xFF;
        
        c_high = S[c_high]; // Sustitución
        c_low = S[c_low];
        
        c_high = apply_permutation(c_high, P); // Permutación
        c_low = apply_permutation(c_low, P);
        
        C = (c_high << 8) | c_low;
    }
    return C;
}

// =========================================================
// 4. MODO DE OPERACIÓN CTR
// =========================================================

uint16_t* ctr_encipher(uint16_t* M, size_t num_blocks, uint16_t round_keys[3], uint8_t* S, const uint8_t P[8], unsigned char* C0_out) {
    uint16_t* C = (uint16_t*)malloc(num_blocks * sizeof(uint16_t));
    
    // Generar C0 (nonce) de forma aleatoria (8 bits)
    uint8_t C0 = rand() % 256; 
    *C0_out = C0;

    for (size_t i = 0; i < num_blocks; i++) {
        uint8_t C1 = (uint8_t)(i % 256); 
        uint16_t counter_block = (C0 << 8) | C1; 

        uint16_t keystream_block = tiny_encrypt(counter_block, round_keys, S, P);
        C[i] = M[i] ^ keystream_block;
    }
    return C;
}

uint16_t* ctr_decipher(uint16_t* C, size_t num_blocks, uint16_t round_keys[3], uint8_t* S, const uint8_t P[8], unsigned char C0_in) {
    uint16_t* M = (uint16_t*)malloc(num_blocks * sizeof(uint16_t));

    for (size_t i = 0; i < num_blocks; i++) {
        uint8_t C1 = (uint8_t)(i % 256); 
        uint16_t counter_block = (C0_in << 8) | C1;

        uint16_t keystream_block = tiny_encrypt(counter_block, round_keys, S, P);
        M[i] = C[i] ^ keystream_block;
    }
    return M;
}

// =========================================================
// 5. FUNCIÓN PRINCIPAL 
// =========================================================
int main() {
    srand((unsigned int)time(NULL));
    
    printf("=== PREPARANDO MATERIAL CRIPTOGRAFICO ===\n");
    
    // 1. Verificación y generación condicional
    if (!file_exists("key.txt")) {
        printf("[*] Generando nueva clave...\n");
        generate_key_file("key.txt");
    } else {
        printf("[+] key.txt ya existe. Usando clave existente.\n");
    }

    if (!file_exists("MRCH_sbox.txt")) {
        printf("[*] Generando nueva S-Box...\n");
        generate_sboxes_files("MRCH_sbox.txt");
    } else {
        printf("[+] MRCH_sbox.txt ya existe. Usando S-Box existente.\n");
    }

    if (!file_exists("pbox.txt")) {
        printf("[*] Generando nueva P-Box...\n");
        generate_pbox_files("pbox.txt");
    } else {
        printf("[+] pbox.txt ya existe. Usando P-Box existente.\n");
    }
    
    // 2. Leer el material
    uint16_t K = read_key("key.txt");
    uint8_t* S = read_sbox("MRCH_sbox.txt");
    uint8_t P[8];
    read_pbox("pbox.txt", P);
    
    if (S == NULL) {
        printf("[-] Error CRITICO: No se pudo leer la S-Box. Abortando.\n");
        return 1;
    }
    
    // 3. Calcular las llaves de ronda
    uint16_t round_keys[3];
    get_round_keys(K, S, round_keys);
    
    printf("[+] Material criptografico cargado correctamente.\n\n");
    printf("=== MODO CTR ===\n");

    // 4. Pedir texto al usuario
    char input_buffer[1024];
    printf("Ingresa el texto que deseas cifrar:\n> ");
    if (fgets(input_buffer, sizeof(input_buffer), stdin) == NULL) return 1;
    input_buffer[strcspn(input_buffer, "\n")] = 0;
    
    FILE* f_orig = fopen("original.txt", "w");
    if (f_orig) {
        fprintf(f_orig, "%s", input_buffer);
        fclose(f_orig);
    }

    size_t len = strlen(input_buffer);
    size_t num_blocks = (len + 1) / 2;
    uint16_t* M = (uint16_t*)malloc(num_blocks * sizeof(uint16_t));
    
    for (size_t i = 0; i < num_blocks; i++) {
        uint8_t b1 = input_buffer[2*i];
        uint8_t b2 = (2*i + 1 < len) ? input_buffer[2*i + 1] : 0x00;
        M[i] = (b1 << 8) | b2;
    }

    // --- CIFRADO ---
    unsigned char C0_almacenado;
    uint16_t* ciphertext = ctr_encipher(M, num_blocks, round_keys, S, P, &C0_almacenado);
    
    FILE* f_cifrado = fopen("cifrado.bin", "wb");
    if (f_cifrado) {
        fwrite(&C0_almacenado, sizeof(unsigned char), 1, f_cifrado);
        fwrite(ciphertext, sizeof(uint16_t), num_blocks, f_cifrado);
        fclose(f_cifrado);
        printf("[*] Archivo 'cifrado.bin' guardado con exito.\n");
    }

    // --- DESCIFRADO ---
    FILE* f_leer_cifrado = fopen("cifrado.bin", "rb");
    if (!f_leer_cifrado) return 1;

    unsigned char C0_leido;
    fread(&C0_leido, sizeof(unsigned char), 1, f_leer_cifrado);
    
    uint16_t* C_leido = (uint16_t*)malloc(num_blocks * sizeof(uint16_t));
    fread(C_leido, sizeof(uint16_t), num_blocks, f_leer_cifrado);
    fclose(f_leer_cifrado);

    uint16_t* decrypted = ctr_decipher(C_leido, num_blocks, round_keys, S, P, C0_leido);

    FILE* f_descifrado = fopen("descifrado.txt", "w");
    if (f_descifrado) {
        for (size_t i = 0; i < num_blocks; i++) {
            uint8_t b1 = (decrypted[i] >> 8) & 0xFF;
            uint8_t b2 = decrypted[i] & 0xFF;
            fputc(b1, f_descifrado);
            if (b2 != 0x00) fputc(b2, f_descifrado);
        }
        fclose(f_descifrado);
        printf("[*] Archivo 'descifrado.txt' guardado con exito.\n\n");
    }

    // --- RESULTADOS FINALES ---
    printf("=== VERIFICACION ===\n");
    printf("C0 Utilizado (Hex) : %02X\n", C0_leido);
    printf("Texto Original     : %s\n", input_buffer);
    printf("Texto Descifrado   : ");
    for (size_t i = 0; i < num_blocks; i++) {
        uint8_t b1 = (decrypted[i] >> 8) & 0xFF;
        uint8_t b2 = decrypted[i] & 0xFF;
        printf("%c", b1);
        if (b2 != 0x00) printf("%c", b2);
    }
    printf("\n");

    // Liberar memoria
    free(M);
    free(ciphertext);
    free(C_leido);
    free(decrypted);
    free(S);

    return 0;
}