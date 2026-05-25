#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

// =========================================================
// FUNCIONES BASE64 (Decodificador)
// =========================================================
static const int b64_index[256] = {
    0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
    0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
    0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0, 62, 63, 62, 62, 63,
    52, 53, 54, 55, 56, 57, 58, 59, 60, 61,  0,  0,  0,  0,  0,  0,
    0,  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14,
    15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,  0,  0,  0,  0, 63,
    0, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40,
    41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51
};

unsigned char* base64_decode(const char* input, size_t len, size_t* out_len) {
    if (len % 4 != 0) return NULL;
    *out_len = len / 4 * 3;
    if (input[len - 1] == '=') (*out_len)--;
    if (input[len - 2] == '=') (*out_len)--;
    
    unsigned char* output = (unsigned char*)malloc(*out_len);
    if (!output) return NULL;
    
    for (size_t i = 0, j = 0; i < len;) {
        uint32_t a = input[i] == '=' ? 0 & i++ : b64_index[(unsigned char)input[i++]];
        uint32_t b = input[i] == '=' ? 0 & i++ : b64_index[(unsigned char)input[i++]];
        uint32_t c = input[i] == '=' ? 0 & i++ : b64_index[(unsigned char)input[i++]];
        uint32_t d = input[i] == '=' ? 0 & i++ : b64_index[(unsigned char)input[i++]];
        uint32_t triple = (a << 18) + (b << 12) + (c << 6) + d;
        if (j < *out_len) output[j++] = (triple >> 16) & 0xFF;
        if (j < *out_len) output[j++] = (triple >> 8) & 0xFF;
        if (j < *out_len) output[j++] = triple & 0xFF;
    }
    return output;
}

// =========================================================
// FUNCIONES TBC (Idénticas a encrypt.c)
// =========================================================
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

uint16_t* ctr_decipher(uint16_t* C, size_t num_blocks, uint16_t round_keys[3], uint8_t* S, const uint8_t P[8], unsigned char C0_in) {
    uint16_t* M = (uint16_t*)malloc(num_blocks * sizeof(uint16_t));
    for (size_t i = 0; i < num_blocks; i++) {
        uint16_t counter_block = (C0_in << 8) | (uint8_t)(i % 256);
        // CTR usa la función de CIFRADO para descifrar
        M[i] = C[i] ^ tiny_encrypt(counter_block, round_keys, S, P);
    }
    return M;
}

// =========================================================
// MAIN - DESCIFRADO
// =========================================================
int main() {
    char file_cipher[100], file_k[100], file_out[100];

    printf("=== TBC16-CTR DECRYPTION (BOB) ===\n");
    printf("1. Nombre del archivo cifrado (Base64): ");
    scanf("%s", file_cipher);
    printf("2. Nombre del archivo de la llave K: ");
    scanf("%s", file_k);
    printf("3. Nombre para guardar el texto recuperado: ");
    scanf("%s", file_out);

    // Leer Base64
    FILE* f_in = fopen(file_cipher, "r");
    if (!f_in) { printf("[-] Error abriendo %s\n", file_cipher); return 1; }
    fseek(f_in, 0, SEEK_END);
    size_t b64_len = ftell(f_in);
    fseek(f_in, 0, SEEK_SET);
    char* b64_buffer = (char*)malloc(b64_len + 1);
    fread(b64_buffer, 1, b64_len, f_in);
    b64_buffer[b64_len] = '\0';
    fclose(f_in);

    // Decodificar Base64 a Bytes Crudos
    size_t raw_len;
    unsigned char* raw_bytes = base64_decode(b64_buffer, b64_len, &raw_len);
    if (!raw_bytes) { printf("[-] Error decodificando Base64.\n"); return 1; }

    // El primer byte es C0, el resto son los bloques cifrados de 16 bits
    unsigned char C0 = raw_bytes[0];
    size_t num_blocks = (raw_len - 1) / 2;
    uint16_t* C_array = (uint16_t*)malloc(num_blocks * sizeof(uint16_t));
    
    for (size_t i = 0; i < num_blocks; i++) {
        C_array[i] = (raw_bytes[1 + (i*2)] << 8) | raw_bytes[2 + (i*2)];
    }

    // Material Criptográfico
    uint16_t K = read_key(file_k);
    uint8_t* S = read_sbox("MRCH_sbox.txt");
    uint8_t P[8];
    read_pbox("pbox.txt", P);
    
    uint16_t round_keys[3];
    get_round_keys(K, S, round_keys);

    // Descifrar
    uint16_t* decrypted = ctr_decipher(C_array, num_blocks, round_keys, S, P, C0);

    // Guardar a archivo
    FILE* f_out = fopen(file_out, "wb");
    if (f_out) {
        for (size_t i = 0; i < num_blocks; i++) {
            uint8_t b1 = (decrypted[i] >> 8) & 0xFF;
            uint8_t b2 = decrypted[i] & 0xFF;
            fputc(b1, f_out);
            if (b2 != 0x00) fputc(b2, f_out); // Ignorar padding nulo
        }
        fclose(f_out);
        printf("\n[+] Exito: Texto recuperado guardado en '%s'.\n", file_out);
        printf("[+] C0 recuperado: %02X\n", C0);
    }

    // Limpieza
    free(b64_buffer); free(raw_bytes); free(C_array); 
    free(decrypted); free(S);
    return 0;
}