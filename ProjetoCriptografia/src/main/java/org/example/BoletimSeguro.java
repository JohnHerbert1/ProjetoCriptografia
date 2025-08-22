package org.example;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

/**
 * Implementa o fluxo pedido na Atividade:
 *  - Gera chave AES (AES/CFB8/NoPadding)
 *  - Gera par de chaves RSA (usado para cifrar a chave AES)
 *  - Assina o boletim com SHA256withRSA
 *  - Simula o envio (escola) e o recebimento (pais)
 *
 */
public class BoletimSeguro {

    // ---------- Helpers de geração de chaves ----------
    public static SecretKey geraChaveAES() throws Exception {
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256); // 256 bits
        return keyGen.generateKey();
    }

    public static IvParameterSpec geraIV() {
        byte[] iv = new byte[16]; // 128 bits
        SecureRandom sr = new SecureRandom();
        sr.nextBytes(iv);
        return new IvParameterSpec(iv);
    }

    public static KeyPair geraRSAKeyPair() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(3072);
        return kpg.generateKeyPair();
    }

    // ---------- AES (CFB8/NoPadding) ----------
    public static byte[] aesEncripta(byte[] dados, SecretKey chave, IvParameterSpec iv) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/CFB8/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, chave, iv);
        return cipher.doFinal(dados);
    }

    public static byte[] aesDecripta(byte[] dadosCifrados, SecretKey chave, IvParameterSpec iv) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/CFB8/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, chave, iv);
        return cipher.doFinal(dadosCifrados);
    }

    // ---------- RSA (usado para cifrar a chave AES) ----------
    // Aqui usamos OAEP com SHA-256 (mais seguro que PKCS#1 v1.5)
    public static byte[] rsaEncripta(byte[] dados, PublicKey chavePublica) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        OAEPParameterSpec oaepParams = new OAEPParameterSpec(
                "SHA-256",
                "MGF1",
                MGF1ParameterSpec.SHA256,
                PSource.PSpecified.DEFAULT
        );
        cipher.init(Cipher.ENCRYPT_MODE, chavePublica, oaepParams);
        return cipher.doFinal(dados);
    }

    public static byte[] rsaDecripta(byte[] dadosCifrados, PrivateKey chavePrivada) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        OAEPParameterSpec oaepParams = new OAEPParameterSpec(
                "SHA-256",
                "MGF1",
                MGF1ParameterSpec.SHA256,
                PSource.PSpecified.DEFAULT
        );
        cipher.init(Cipher.DECRYPT_MODE, chavePrivada, oaepParams);
        return cipher.doFinal(dadosCifrados);
    }

    // ---------- Assinatura digital (SHA256withRSA) ----------
    public static byte[] assina(byte[] dados, PrivateKey chavePrivada) throws Exception {
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(chavePrivada);
        sig.update(dados);
        return sig.sign();
    }

    public static boolean verifica(byte[] dados, byte[] assinatura, PublicKey chavePublica) throws Exception {
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initVerify(chavePublica);
        sig.update(dados);
        return sig.verify(assinatura);
    }

    // ---------- Utilitários de I/O (salva arquivos binários e chaves em Base64) ----------
    public static void salvaBytes(Path path, byte[] dados) throws IOException {
        Files.write(path, dados);
    }

    public static void salvaBase64(Path path, byte[] dados) throws IOException {
        String b64 = Base64.getEncoder().encodeToString(dados);
        Files.writeString(path, b64, StandardCharsets.UTF_8);
    }

    public static PrivateKey loadPrivateKeyFromBytes(byte[] pkcs8Bytes) throws Exception {
        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(pkcs8Bytes);
        KeyFactory kf = KeyFactory.getInstance("RSA");
        return kf.generatePrivate(spec);
    }

    public static PublicKey loadPublicKeyFromBytes(byte[] x509Bytes) throws Exception {
        X509EncodedKeySpec spec = new X509EncodedKeySpec(x509Bytes);
        KeyFactory kf = KeyFactory.getInstance("RSA");
        return kf.generatePublic(spec);
    }

    // ---------- Main: simula escola -> pais ----------
    public static void main(String[] args) throws Exception {
        // 1) Preparação: gerar pares de chaves (escola e pais)
        System.out.println("Gerando pares RSA para escola e pais...");
        KeyPair keyPairEscola = geraRSAKeyPair();
        KeyPair keyPairPais = geraRSAKeyPair();

        // salvar chaves (Base64) para inspeção / compartilhamento
        salvaBase64(Path.of("escola_publica.key"), keyPairEscola.getPublic().getEncoded());
        salvaBase64(Path.of("escola_privada.key"), keyPairEscola.getPrivate().getEncoded());
        salvaBase64(Path.of("pais_publica.key"), keyPairPais.getPublic().getEncoded());
        salvaBase64(Path.of("pais_privada.key"), keyPairPais.getPrivate().getEncoded());

        // 2) Escola gera chave AES + IV
        SecretKey aesKey = geraChaveAES();
        IvParameterSpec iv = geraIV();

        // salvar IV e chave AES (criptografada depois). Não salvar chave AES em claro em produção!
        salvaBase64(Path.of("iv.b64"), iv.getIV());
        // só para demonstração: salvar chave AES em claro (NÃO FAÇA ISSO EM PRODUÇÃO)
        salvaBase64(Path.of("aes_key_clear.b64"), aesKey.getEncoded());

        // 3) Escola prepara o boletim (pode ser lido de um arquivo). Aqui usamos uma String de exemplo
        String boletim = "Boletim escolar do aluno João:\n- Matemática: 9.0\n- Português: 8.5\n- História: 7.5\n";
        byte[] boletimBytes = boletim.getBytes(StandardCharsets.UTF_8);
        salvaBytes(Path.of("boletim_original.txt"), boletimBytes);

        // 4) Escola cifra o boletim com AES/CFB8/NoPadding
        byte[] boletimCifrado = aesEncripta(boletimBytes, aesKey, iv);
        salvaBytes(Path.of("boletim.enc"), boletimCifrado);

        // 5) Escola cifra a chave AES com a chave pública dos pais (RSA)
        byte[] aesKeyCifrada = rsaEncripta(aesKey.getEncoded(), keyPairPais.getPublic());
        salvaBytes(Path.of("aes_key.enc"), aesKeyCifrada);

        // 6) Escola assina digitalmente o boletim (assina o conteúdo original)
        byte[] assinatura = assina(boletimBytes, keyPairEscola.getPrivate());
        salvaBytes(Path.of("boletim.sig"), assinatura);

        System.out.println("=== Arquivos gerados pela escola (enviar para os pais) ===");
        System.out.println("boletim.enc  -> boletim cifrado (AES)");
        System.out.println("aes_key.enc  -> chave AES cifrada com RSA (chave pública dos pais)");
        System.out.println("boletim.sig  -> assinatura (SHA256withRSA) do boletim original");
        System.out.println("iv.b64       -> IV usado no AES (necessário para descriptografia)");
        System.out.println("(opcional) aes_key_clear.b64 -> SOMENTE PARA DEMONSTRAÇÃO (NUNCA EM PRODUÇÃO)");

        // ---------- Simula o lado dos pais recebendo os arquivos ----------
        System.out.println("\nSimulação: pais recebem os arquivos e processam...\n");

        // Ler dados (na prática estes bytes teriam sido recebidos por e-mail/transferência segura)
        byte[] recebidoBoletimCifrado = Files.readAllBytes(Path.of("boletim.enc"));
        byte[] recebidoAesKeyCifrada = Files.readAllBytes(Path.of("aes_key.enc"));
        byte[] recebidoAssinatura = Files.readAllBytes(Path.of("boletim.sig"));
        byte[] recebidoIv = Base64.getDecoder().decode(Files.readString(Path.of("iv.b64")));

        // Os pais usam sua chave privada para descriptografar a chave AES
        byte[] aesKeyBytesDescript = rsaDecripta(recebidoAesKeyCifrada, keyPairPais.getPrivate());
        SecretKey chaveAESRecuperada = new SecretKeySpec(aesKeyBytesDescript, "AES");

        // Usam AES + IV para descriptografar o boletim
        IvParameterSpec ivDosPais = new IvParameterSpec(recebidoIv);
        byte[] boletimAberto = aesDecripta(recebidoBoletimCifrado, chaveAESRecuperada, ivDosPais);
        salvaBytes(Path.of("boletim_recebido.txt"), boletimAberto);

        // Verificam a assinatura usando a chave pública da escola
        boolean valida = verifica(boletimAberto, recebidoAssinatura, keyPairEscola.getPublic());

        System.out.println("Boletim descriptografado pelos pais (boletim_recebido.txt):\n");
        System.out.println(new String(boletimAberto, StandardCharsets.UTF_8));
        System.out.println("Assinatura válida (integridade + autenticidade)? " + valida);

        System.out.println("\nFim da simulação.");
    }
}
