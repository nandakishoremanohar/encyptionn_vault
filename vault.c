#include <sodium.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define USER_FILE "user.dat"
#define MASTER_FILE "master.key"

unsigned char master_key[crypto_secretbox_KEYBYTES];

/* ---------- SIGNUP ---------- */

void signup() {

    char password[256];
    char hash[crypto_pwhash_STRBYTES];

    printf("Create password: ");
    scanf("%255s", password);

    if (crypto_pwhash_str(hash, password, strlen(password),
        crypto_pwhash_OPSLIMIT_INTERACTIVE,
        crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0) {
        printf("Hash failed\n");
        exit(1);
    }

    FILE *f = fopen(USER_FILE,"w");
    fprintf(f,"%s",hash);
    fclose(f);

    randombytes_buf(master_key,sizeof master_key);

    unsigned char salt[crypto_pwhash_SALTBYTES];
    randombytes_buf(salt,sizeof salt);

    unsigned char kek[crypto_secretbox_KEYBYTES];

    crypto_pwhash(kek,sizeof kek,password,strlen(password),
                  salt,
                  crypto_pwhash_OPSLIMIT_INTERACTIVE,
                  crypto_pwhash_MEMLIMIT_INTERACTIVE,
                  crypto_pwhash_ALG_DEFAULT);

    unsigned char nonce[crypto_secretbox_NONCEBYTES];
    randombytes_buf(nonce,sizeof nonce);

    unsigned char cipher[sizeof master_key + crypto_secretbox_MACBYTES];

    crypto_secretbox_easy(cipher, master_key, sizeof master_key, nonce, kek);

    FILE *m = fopen(MASTER_FILE,"wb");
    fwrite(salt,1,sizeof salt,m);
    fwrite(nonce,1,sizeof nonce,m);
    fwrite(cipher,1,sizeof cipher,m);
    fclose(m);

    sodium_memzero(kek,sizeof kek);

    printf("Signup complete\n");
}

/* ---------- LOGIN ---------- */

int login() {

    char password[256];
    char hash[crypto_pwhash_STRBYTES];

    FILE *f = fopen(USER_FILE,"r");
    if(!f) return 0;

    fgets(hash,sizeof hash,f);
    fclose(f);

    printf("Password: ");
    scanf("%255s",password);

    if(crypto_pwhash_str_verify(hash,password,strlen(password))!=0){
        printf("Wrong password\n");
        return 0;
    }

    FILE *m = fopen(MASTER_FILE,"rb");

    unsigned char salt[crypto_pwhash_SALTBYTES];
    unsigned char nonce[crypto_secretbox_NONCEBYTES];
    unsigned char cipher[sizeof master_key + crypto_secretbox_MACBYTES];

    fread(salt,1,sizeof salt,m);
    fread(nonce,1,sizeof nonce,m);
    fread(cipher,1,sizeof cipher,m);
    fclose(m);

    unsigned char kek[crypto_secretbox_KEYBYTES];

    crypto_pwhash(kek,sizeof kek,password,strlen(password),
                  salt,
                  crypto_pwhash_OPSLIMIT_INTERACTIVE,
                  crypto_pwhash_MEMLIMIT_INTERACTIVE,
                  crypto_pwhash_ALG_DEFAULT);

    if(crypto_secretbox_open_easy(master_key,cipher,sizeof cipher,nonce,kek)!=0){
        printf("Vault corrupted\n");
        return 0;
    }

    sodium_memzero(kek,sizeof kek);

    printf("Login successful\n");
    return 1;
}

/* ---------- ENCRYPT FILE ---------- */

void encrypt_file(char *in,char *out){

    FILE *fi=fopen(in,"rb");
    fseek(fi,0,SEEK_END);
    long size=ftell(fi);
    rewind(fi);

    unsigned char *data=malloc(size);
    fread(data,1,size,fi);
    fclose(fi);

    unsigned char nonce[crypto_secretbox_NONCEBYTES];
    randombytes_buf(nonce,sizeof nonce);

    unsigned char *cipher=malloc(size+crypto_secretbox_MACBYTES);

    crypto_secretbox_easy(cipher,data,size,nonce,master_key);

    FILE *fo=fopen(out,"wb");
    fwrite(nonce,1,sizeof nonce,fo);
    fwrite(cipher,1,size+crypto_secretbox_MACBYTES,fo);
    fclose(fo);

    free(data);
    free(cipher);

    printf("File encrypted\n");
}

/* ---------- DECRYPT FILE ---------- */

void decrypt_file(char *in,char *out){

    FILE *fi=fopen(in,"rb");

    unsigned char nonce[crypto_secretbox_NONCEBYTES];
    fread(nonce,1,sizeof nonce,fi);

    fseek(fi,0,SEEK_END);
    long size=ftell(fi)-sizeof nonce;
    rewind(fi);
    fseek(fi,sizeof nonce,SEEK_SET);

    unsigned char *cipher=malloc(size);
    fread(cipher,1,size,fi);
    fclose(fi);

    unsigned char *plain=malloc(size);

    if(crypto_secretbox_open_easy(plain,cipher,size,nonce,master_key)!=0){
        printf("Decryption failed\n");
        return;
    }

    FILE *fo=fopen(out,"wb");
    fwrite(plain,1,size-crypto_secretbox_MACBYTES,fo);
    fclose(fo);

    free(cipher);
    free(plain);

    printf("File decrypted\n");
}

/* ---------- MAIN ---------- */

int main(){

    if(sodium_init()<0) return 1;

    int c;

    printf("1 signup\n2 login\n");
    scanf("%d",&c);

    if(c==1){
        signup();
        return 0;
    }

    if(!login()) return 0;

    printf("1 encrypt file\n2 decrypt file\n");
    scanf("%d",&c);

    char in[256],out[256];

    printf("input file: ");
    scanf("%255s",in);

    printf("output file: ");
    scanf("%255s",out);

    if(c==1)
        encrypt_file(in,out);
    else
        decrypt_file(in,out);

    sodium_memzero(master_key,sizeof master_key);

    return 0;
}