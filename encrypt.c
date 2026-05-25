#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <time.h>
#include <string.h>

// =========================================================
// 1. FUNCIONES BASE64
// =========================================================
static const char b64_table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

char* base64_encode(const unsigned char* input, size_t len) {
    char* output = (char*)malloc(4 * ((len + 2) / 3) + 1);
    if (!output) return NULL;
    size_t i = 0, j = 0;
    while (i < len) {
        uint32_t octet_a = i < len ? input[i++] : 0;
        uint32_t octet_b = i < len ? input[i++] : 0;
        uint32_t octet_c = i < len ? input[i++] : 0;
        uint32_t triple = (octet_a << 16) + (octet_b << 8) + octet_c;
        output[j++] = b64_table[(triple >> 18) & 0x3F];
        output[j++] = b64_table[(triple >> 12) & 0x3F];
        output[j++] = i > len + 1 ? '=' : b64_table[(triple >> 6) & 0x3F];
        output[j++] = i > len ? '=' : b64_table[triple & 0x3F];
    }
    output[j] = '\0';
    return output;
}

// =========================================================
// 2. FUNCIONES DE GENERACIÓN Y LECTURA (TBC)
// =========================================================
void generate_key_file(const char* filename){
    uint16_t K = rand() % 0x10000; 
    FILE* f = fopen(filename, "w");
    if (f) {
        fprintf(f, "%04X", K);
        fclose(f);
        printf("[+] %s generado correctamente (Nueva Llave: %04X).\n", filename, K);
    }
}

void generate_sboxes_files(const char* file_s){
    uint8_t S[256];
    for(int i = 0; i < 256; i++) S[i] = (uint8_t) i;
    for (int i = 255; i > 0; i--){
        int j = rand() % (i + 1);
        uint8_t temp = S[i]; S[i] = S[j]; S[j] = temp;
    }
    FILE* f = fopen(file_s, "w");
    if(f) {
        fprintf(f, "z   |");
        for (int i = 0; i < 256; i++) fprintf(f, " %02X |", i);
        fprintf(f, "\nS(z)|");
        for (int i = 0; i < 256; i++) fprintf(f, " %02X |", S[i]);
        fclose(f);
        printf("[+] %s generado correctamente (Nueva S-Box).\n", file_s);
    }
}

void generate_pbox_files(const char* file_p) {
    uint8_t P[8];
    for (int i = 0; i < 8; i++) P[i] = (uint8_t)i;
    for (int i = 7; i > 0; i--) {
        int j = rand() % (i + 1);
        uint8_t temp = P[i]; P[i] = P[j]; P[j] = temp;
    }
    FILE* f = fopen(file_p, "w");
    if (f) {
        for (int i = 0; i < 8; i++) fprintf(f, "%d ", P[i]);
        fclose(f);
        printf("[+] %s generado correctamente (Nueva P-Box).\n", file_p);
    }
}

uint16_t read_key(const char* filename) {
    FILE* f = fopen(filename, "r");
    if (!f) return 0;
    unsigned int k_val; fscanf(f, "%x", &k_val); fclose(f);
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
    fclose(f); return S;
}

void read_pbox(const char* filename, uint8_t P[8]) {
    FILE* f = fopen(filename, "r");
    if (f) {
        for (int i = 0; i < 8; i++) { int val; fscanf(f, "%d", &val); P[i] = (uint8_t)val; }
        fclose(f);
    }
}

uint8_t r(uint8_t w) { return ((w & 0xF0) >> 4) | ((w & 0x0F) << 4); }

uint8_t apply_permutation(uint8_t s, const uint8_t P[8]) {
    uint8_t result = 0;
    for (int i = 0; i < 8; i++) { result |= (((s >> P[i]) & 1) << i); }
    return result;
}

void get_round_keys(uint16_t K, uint8_t* S, uint16_t round_keys[3]) {
    uint8_t w0 = (K >> 8) & 0xFF, w1 = K & 0xFF, r_w1 = r(w1);
    uint8_t w2 = w0 ^ 0x80 ^ S[r_w1], w3 = w2 ^ w1, r_w3 = r(w3);
    uint8_t w4 = w2 ^ 0x30 ^ S[r_w3], w5 = w4 ^ w3;
    round_keys[0] = K; round_keys[1] = (w2 << 8) | w3; round_keys[2] = (w4 << 8) | w5;
}

uint16_t tiny_encrypt(uint16_t M, uint16_t round_keys[3], uint8_t* S, const uint8_t P[8]){
    uint16_t C = M;
    for (int i = 0; i < 3; i++) {
        C = C ^ round_keys[i];
        uint8_t c_high = S[(C >> 8) & 0xFF], c_low = S[C & 0xFF];
        C = (apply_permutation(c_high, P) << 8) | apply_permutation(c_low, P);
    }
    return C;
}

uint16_t* ctr_encipher(uint16_t* M, size_t num_blocks, uint16_t round_keys[3], uint8_t* S, const uint8_t P[8], unsigned char* C0_out) {
    uint16_t* C = (uint16_t*)malloc(num_blocks * sizeof(uint16_t));
    uint8_t C0 = rand() % 256; 
    *C0_out = C0;
    for (size_t i = 0; i < num_blocks; i++) {
        uint16_t counter_block = (C0 << 8) | (uint8_t)(i % 256); 
        C[i] = M[i] ^ tiny_encrypt(counter_block, round_keys, S, P);
    }
    return C;
}

// =========================================================
// MAIN - CIFRADO (ALICE)
// =========================================================
int main() {
    srand((unsigned int)time(NULL));
    char file_pt[100], file_k[100], file_out[100];

    printf("=== TBC16-CTR ENCRYPTION (ALICE) ===\n");
    
    // Generación obligatoria de material (sobrescribe lo anterior)
    printf("[*] Generando nuevo material criptografico...\n");
    generate_key_file("key.txt");
    generate_sboxes_files("MRCH_sbox.txt");
    generate_pbox_files("pbox.txt");
    printf("\n");

    printf("1. Nombre del archivo con texto plano: ");
    scanf("%s", file_pt);
    printf("2. Nombre del archivo de la llave K (ej. key.txt): ");
    scanf("%s", file_k);
    printf("3. Nombre para guardar el cifrado (Base64): ");
    scanf("%s", file_out);

    // Leer texto plano
    FILE* f_in = fopen(file_pt, "rb");
    if (!f_in) { printf("[-] Error abriendo %s\n", file_pt); return 1; }
    fseek(f_in, 0, SEEK_END);
    size_t len = ftell(f_in);
    fseek(f_in, 0, SEEK_SET);
    unsigned char* pt_buffer = (unsigned char*)malloc(len);
    fread(pt_buffer, 1, len, f_in);
    fclose(f_in);

    // Preparar material criptografico (leyendo los que acabamos de generar)
    uint16_t K = read_key(file_k);
    uint8_t* S = read_sbox("MRCH_sbox.txt");
    uint8_t P[8];
    read_pbox("pbox.txt", P);
    if (!S) { printf("[-] Error: Faltan S-Box o P-Box.\n"); return 1; }

    uint16_t round_keys[3];
    get_round_keys(K, S, round_keys);

    // Formatear a bloques de 16 bits
    size_t num_blocks = (len + 1) / 2;
    uint16_t* M = (uint16_t*)malloc(num_blocks * sizeof(uint16_t));
    for (size_t i = 0; i < num_blocks; i++) {
        uint8_t b1 = pt_buffer[2*i];
        uint8_t b2 = (2*i + 1 < len) ? pt_buffer[2*i + 1] : 0x00;
        M[i] = (b1 << 8) | b2;
    }

    // Cifrar
    unsigned char C0;
    uint16_t* ciphertext = ctr_encipher(M, num_blocks, round_keys, S, P, &C0);

    // Empaquetar C0 + Cifrado en bytes para convertir a Base64
    size_t byte_len = 1 + (num_blocks * 2);
    unsigned char* raw_bytes = (unsigned char*)malloc(byte_len);
    raw_bytes[0] = C0; // El contador va al inicio
    for (size_t i = 0; i < num_blocks; i++) {
        raw_bytes[1 + (i*2)] = (ciphertext[i] >> 8) & 0xFF;
        raw_bytes[2 + (i*2)] = ciphertext[i] & 0xFF;
    }

    // Convertir a Base64 y guardar
    char* b64_string = base64_encode(raw_bytes, byte_len);
    FILE* f_out = fopen(file_out, "w");
    if (f_out) {
        fprintf(f_out, "%s", b64_string);
        fclose(f_out);
        printf("\n[+] Exito: Archivo '%s' guardado en Base64.\n", file_out);
        printf("[+] C0 utilizado: %02X\n", C0);
    }

    // Limpieza
    free(pt_buffer); free(M); free(ciphertext); 
    free(raw_bytes); free(b64_string); free(S);
    return 0;
}