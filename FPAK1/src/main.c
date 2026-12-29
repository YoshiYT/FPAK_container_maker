#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#mono termux.h

#pragma pack(push, 1)
typedef struct {
    char name[100];
    char mode[8];
    char uid[8];
    char gid[8];
    char size[12];
    char mtime[12];
    char chksum[8];
    char typeflag;
    char linkname[100];
    char magic[6];
    char version[2];
    char uname[32];
    char gname[32];
    char devmajor[8];
    char devminor[8];
    char prefix[155];
    char pad[12];
} UstarHeader;

typedef struct {
    char     magic[5];   // "FPST2"
    uint32_t created_ts;
    uint8_t  secret[32]; // 256-bit key
} Fpst2Key;

typedef struct {
    char     magic[6];   // "FPSIGN"
    uint32_t sign_ts;
    uint64_t payload_bytes;
    uint8_t  digest[32]; // 256-bit signature
} FpsignBlock;
#pragma pack(pop)

const char* base_name(const char* path) {
    const char* s = strrchr(path, '/');
    return s ? s + 1 : path;
}

void fill_ustar_header(UstarHeader* h, const char* filename, uint64_t fsize, char typeflag) {
    memset(h, 0, sizeof(UstarHeader));
    strncpy(h->name, filename, 99);
    strcpy(h->mode, typeflag == '5' ? "0000755" : "0000644");
    strcpy(h->uid,  "0000000");
    strcpy(h->gid,  "0000000");
    snprintf(h->size, sizeof(h->size), "%011llo", (unsigned long long)fsize);
    snprintf(h->mtime, sizeof(h->mtime), "%011lo", (unsigned long)time(NULL));
    memset(h->chksum, ' ', 8);
    h->typeflag = typeflag;
    memcpy(h->magic, "ustar", 6);
    memcpy(h->version, "00", 2);
    strcpy(h->uname, "root");
    strcpy(h->gname, "root");

    unsigned int sum = 0;
    const uint8_t* p = (const uint8_t*)h;
    for (size_t i = 0; i < sizeof(UstarHeader); i++) sum += p[i];
    snprintf(h->chksum, sizeof(h->chksum), "%06o", sum);
    h->chksum[6] = '\0';
    h->chksum[7] = ' ';
}

// 256-битный ключевой хэш (HMAC-подобная губка по данным + ключу)
void compute_fpak2_mac(const uint8_t* data, size_t len, const uint8_t key[32], uint8_t out[32]) {
    uint64_t s[4] = {
        0x6a09e667f3bcc908ULL,
        0xbb67ae8584caa73bULL,
        0x3c6ef372fe94f82bULL,
        0xa54ff53a5f1d36f1ULL
    };
    const uint64_t* k64 = (const uint64_t*)key;
    for (int i = 0; i < 4; i++) s[i] ^= k64[i];

    for (size_t i = 0; i < len; i++) {
        uint64_t b = (uint64_t)data[i] + (i * 0x9e3779b97f4a7c15ULL);
        s[i & 3] ^= b;
        s[0] = (s[0] << 13 | s[0] >> 51) + s[1];
        s[1] = (s[1] << 29 | s[1] >> 35) ^ s[2];
        s[2] = (s[2] << 41 | s[2] >> 23) + s[3];
        s[3] = (s[3] << 53 | s[3] >> 11) ^ s[0];
    }
    for (int r = 0; r < 8; r++) {
        for (int i = 0; i < 4; i++) {
            s[i] ^= k64[(i + r) & 3];
            s[i] = (s[i] << 17 | s[i] >> 47) * 0xbf58476d1ce4e5b9ULL;
        }
    }
    memcpy(out, s, 32);
}

int cmd_keygen(const char* key_path) {
    Fpst2Key k;
    memcpy(k.magic, "FPST2", 5);
    k.created_ts = (uint32_t)time(NULL);

    FILE* urnd = fopen("/dev/urandom", "rb");
    if (urnd) {
        fread(k.secret, 1, 32, urnd);
        fclose(urnd);
    } else {
        srand((unsigned int)time(NULL));
        for (int i = 0; i < 32; i++) k.secret[i] = (uint8_t)(rand() & 0xFF);
    }

    FILE* out = fopen(key_path, "wb");
    if (!out) {
        echo("[FPAK2] Ошибка записи ключа!");
        return 1;
    }
    fwrite(&k, sizeof(k), 1, out);
    fclose(out);

    printf("[FPAK2] Ключ сгенерирован: %s (256-bit FPST2)\n", key_path);
    return 0;
}

int cmd_pack(const char* out_path, int file_cnt, char** files) {
    FILE* out = fopen(out_path, "wb");
    if (!out) {
        echo("[FPAK2] Ошибка создания выходного файла!");
        return 1;
    }

    uint8_t zero_block[512] = {0};

    for (int i = 0; i < file_cnt; i++) {
        FILE* in = fopen(files[i], "rb");
        if (!in) {
            printf("[FPAK2] Не найден файл: %s\n", files[i]);
            fclose(out);
            return 1;
        }
        fseek(in, 0, SEEK_END);
        uint64_t sz = (uint64_t)ftell(in);
        fseek(in, 0, SEEK_SET);

        const char* name = base_name(files[i]);
        UstarHeader hdr;
        fill_ustar_header(&hdr, name, sz, '0');
        fwrite(&hdr, 1, sizeof(UstarHeader), out);

        uint8_t buf[4096];
        size_t n;
        while ((n = fread(buf, 1, sizeof(buf), in)) > 0) {
            fwrite(buf, 1, n, out);
        }
        fclose(in);

        size_t rem = sz % 512;
        if (rem > 0) fwrite(zero_block, 1, 512 - rem, out);

        printf("  + %s (%llu Б)\n", name, (unsigned long long)sz);
    }

    fwrite(zero_block, 1, 512, out);
    fwrite(zero_block, 1, 512, out);
    fclose(out);

    printf("[FPAK2] Контейнер собран: %s\n", out_path);
    return 0;
}

// Находит смещение конца полезных блоков USTAR (до нулевых блоков или до существующей записи sign/)
size_t find_ustar_payload_end(const uint8_t* data, size_t total_sz) {
    size_t pos = 0;
    while (pos + 512 <= total_sz) {
        const UstarHeader* h = (const UstarHeader*)(data + pos);
        if (h->name[0] == '\0') break;
        if (strncmp(h->name, "sign/", 5) == 0 || strcmp(h->name, "sign") == 0) break;

        uint64_t fsz = strtoull(h->size, NULL, 8);
        size_t blocks = (size_t)((fsz + 511) / 512);
        pos += 512 + blocks * 512;
    }
    return pos;
}

int cmd_sign(const char* key_path, const char* fpk_path) {
    FILE* kf = fopen(key_path, "rb");
    if (!kf) {
        printf("[FPAK2] Ключ не найден: %s\n", key_path);
        return 1;
    }
    Fpst2Key key;
    if (fread(&key, 1, sizeof(key), kf) != sizeof(key) || memcmp(key.magic, "FPST2", 5) != 0) {
        fclose(kf);
        echo("[FPAK2] Неверный формат ключа .fpst2!");
        return 1;
    }
    fclose(kf);

    FILE* pf = fopen(fpk_path, "rb");
    if (!pf) {
        printf("[FPAK2] Файл не найден: %s\n", fpk_path);
        return 1;
    }
    fseek(pf, 0, SEEK_END);
    size_t total_sz = (size_t)ftell(pf);
    fseek(pf, 0, SEEK_SET);
    uint8_t* data = malloc(total_sz ? total_sz : 1);
    if (total_sz > 0) fread(data, 1, total_sz, pf);
    fclose(pf);

    size_t payload_end = find_ustar_payload_end(data, total_sz);
    if (payload_end == 0) {
        free(data);
        echo("[FPAK2] Файл пуст или не является контейнером .fpk2!");
        return 1;
    }

    FpsignBlock sig;
    memcpy(sig.magic, "FPSIGN", 6);
    sig.sign_ts = (uint32_t)time(NULL);
    sig.payload_bytes = (uint64_t)payload_end;
    compute_fpak2_mac(data, payload_end, key.secret, sig.digest);

    FILE* out = fopen(fpk_path, "wb");
    if (!out) {
        free(data);
        echo("[FPAK2] Ошибка перезаписи файла при подписи!");
        return 1;
    }

    // 1. Записываем исходные данные контейнера до конца полезных секций
    fwrite(data, 1, payload_end, out);

    // 2. Записываем заголовок папки sign/
    UstarHeader dir_hdr;
    fill_ustar_header(&dir_hdr, "sign/", 0, '5');
    fwrite(&dir_hdr, 1, sizeof(UstarHeader), out);

    // 3. Записываем файл sign/signature.fpsign
    UstarHeader sig_hdr;
    fill_ustar_header(&sig_hdr, "sign/signature.fpsign", sizeof(FpsignBlock), '0');
    fwrite(&sig_hdr, 1, sizeof(UstarHeader), out);
    fwrite(&sig, 1, sizeof(FpsignBlock), out);

    uint8_t zero_block[512] = {0};
    size_t rem = sizeof(FpsignBlock) % 512;
    if (rem > 0) fwrite(zero_block, 1, 512 - rem, out);

    // 4. Финальные 2 нулевых блока USTAR
    fwrite(zero_block, 1, 512, out);
    fwrite(zero_block, 1, 512, out);
    fclose(out);
    free(data);

    printf("[FPAK2] Подписано: %s -> sign/signature.fpsign (%zu Б)\n", fpk_path, sizeof(FpsignBlock));
    return 0;
}

int cmd_verify(const char* key_path, const char* fpk_path) {
    FILE* kf = fopen(key_path, "rb");
    if (!kf) { printf("[FPAK2] Ключ не найден: %s\n", key_path); return 1; }
    Fpst2Key key;
    if (fread(&key, 1, sizeof(key), kf) != sizeof(key) || memcmp(key.magic, "FPST2", 5) != 0) {
        fclose(kf); echo("[FPAK2] Неверный ключ .fpst2!"); return 1;
    }
    fclose(kf);

    FILE* pf = fopen(fpk_path, "rb");
    if (!pf) { printf("[FPAK2] Файл не найден: %s\n", fpk_path); return 1; }
    fseek(pf, 0, SEEK_END);
    size_t total_sz = (size_t)ftell(pf);
    fseek(pf, 0, SEEK_SET);
    uint8_t* data = malloc(total_sz ? total_sz : 1);
    if (total_sz > 0) fread(data, 1, total_sz, pf);
    fclose(pf);

    size_t pos = 0;
    size_t payload_end = 0;
    const FpsignBlock* found_sig = NULL;

    while (pos + 512 <= total_sz) {
        const UstarHeader* h = (const UstarHeader*)(data + pos);
        if (h->name[0] == '\0') break;
        uint64_t fsz = strtoull(h->size, NULL, 8);
        if (strcmp(h->name, "sign/signature.fpsign") == 0 && fsz == sizeof(FpsignBlock)) {
            found_sig = (const FpsignBlock*)(data + pos + 512);
            break;
        }
        if (strncmp(h->name, "sign/", 5) != 0 && strcmp(h->name, "sign") != 0) {
            payload_end = pos + 512 + (size_t)((fsz + 511) / 512) * 512;
        }
        pos += 512 + (size_t)((fsz + 511) / 512) * 512;
    }

    if (!found_sig || memcmp(found_sig->magic, "FPSIGN", 6) != 0) {
        free(data);
        echo("[FPAK2] Подпись sign/signature.fpsign не найдена!");
        return 1;
    }

    uint8_t calc[32];
    compute_fpak2_mac(data, payload_end, key.secret, calc);
    int ok = (found_sig->payload_bytes == payload_end && memcmp(calc, found_sig->digest, 32) == 0);
    free(data);

    if (ok) {
        echo("[FPAK2] Подпись ВАЛИДНА (OK)");
        return 0;
    } else {
        echo("[FPAK2] ОШИБКА: Подпись не совпадает или файл изменён!");
        return 1;
    }
}

int main(int argc, char** argv) {
    if (argc < 3) {
        echo("[monoM] FPAK2 — вложенные контейнеры .fpk2 с подписью .fpst2");
        printf("Использование:\n"
               "  FPAK2 <выход.fpk2> <файл1> [файл2 ...]\n"
               "  FPAK2 keygen <ключ.fpst2>\n"
               "  FPAK2 sign <ключ.fpst2> <файл.fpk2>\n"
               "  FPAK2 verify <ключ.fpst2> <файл.fpk2>\n");
        return 1;
    }
if (strcmp(argv[1], "keygen") == 0) {
return cmd_keygen(argv[2]);
} else if (strcmp(argv[1], "sign") == 0 && argc >= 4) {
return cmd_sign(argv[2], argv[3]);
} else if (strcmp(argv[1], "verify") == 0 && argc >= 4) {
return cmd_verify(argv[2], argv[3]);
} else if (strcmp(argv[1], "pack") == 0 && argc >= 4) {
return cmd_pack(argv[2], argc - 3, argv + 3);
}
return cmd_pack(argv[1], argc - 2, argv + 2);
}
