#!/usr/bin/env python3
"""Cifra y descifra archivos con Kalyna-512 en modo GCM.

Uso:
    python3 core.py c archivo        crea archivo.enc
    python3 core.py d archivo.enc    recupera archivo

Formato KLN2 compatible con la version anterior.
"""
import getpass
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request

BASE = os.path.expanduser("~/.kalyna")
JAR_NAME = "bcprov-jdk18on-1.87.jar"
JAR = os.path.join(BASE, JAR_NAME)
JAR_URL = ("https://repo1.maven.org/maven2/org/bouncycastle/"
           "bcprov-jdk18on/1.87/" + JAR_NAME)
# SHA-256 oficial publicado por Maven Central para ese JAR exacto.
JAR_SHA256 = "12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa"
MAX_JAR_BYTES = 32 * 1024 * 1024

JAVA_SRC = r'''
import org.bouncycastle.crypto.engines.DSTU7624Engine;
import org.bouncycastle.crypto.modes.KGCMBlockCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.io.*;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

public class Kalyna {
    static final byte[] MAGIC = "KLN2".getBytes(StandardCharsets.US_ASCII);
    static final int MAC = 16;
    static final int CHUNK = (1 << 20) - 64;
    static final int ITER = 600000;
    static final int HEADER = 80;

    static byte[] derive(char[] pw, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(pw, salt, ITER, 512);
        try {
            SecretKeyFactory f =
                SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512");
            return f.generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
        }
    }

    static byte[] run(boolean enc, byte[] key, byte[] nonce, byte[] aad,
                      byte[] data, int len) throws Exception {
        KGCMBlockCipher c = new KGCMBlockCipher(new DSTU7624Engine(512));
        c.init(enc, new AEADParameters(
            new KeyParameter(key), MAC * 8, nonce, aad));
        byte[] out = new byte[c.getOutputSize(len)];
        int n = c.processBytes(data, 0, len, out, 0);
        n += c.doFinal(out, n);
        return Arrays.copyOf(out, n);
    }

    static byte[] cat(byte[]... parts) {
        int total = 0;
        for (byte[] p : parts) total += p.length;
        byte[] r = new byte[total];
        int o = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, r, o, p.length);
            o += p.length;
        }
        return r;
    }

    static byte[] aadOf(byte[] header, byte[] counter, boolean fin)
            throws Exception {
        return MessageDigest.getInstance("SHA-512").digest(
            cat(header, counter, new byte[]{(byte) (fin ? 1 : 0)}));
    }

    static byte[] ctr(long i) {
        return ByteBuffer.allocate(8).putLong(i).array();
    }

    static int readFull(InputStream in, byte[] b) throws IOException {
        int total = 0;
        while (total < b.length) {
            int r = in.read(b, total, b.length - total);
            if (r < 0) break;
            total += r;
        }
        return total;
    }

    static void encrypt(String inPath, String tmpPath, char[] pw)
            throws Exception {
        SecureRandom rnd = new SecureRandom();
        byte[] salt = new byte[16];
        byte[] prefix = new byte[56];
        rnd.nextBytes(salt);
        rnd.nextBytes(prefix);
        byte[] header = cat(MAGIC, salt, prefix,
            ByteBuffer.allocate(4).putInt(CHUNK).array());
        byte[] key = derive(pw, salt);
        try (InputStream in = new BufferedInputStream(
                 new FileInputStream(inPath), 1 << 16);
             FileOutputStream fos = new FileOutputStream(tmpPath);
             OutputStream out = new BufferedOutputStream(fos, 1 << 16)) {
            out.write(header);
            byte[] cur = new byte[CHUNK];
            int curLen = readFull(in, cur);
            long i = 0;
            while (true) {
                boolean fin = curLen < CHUNK;
                byte[] plain = cur;
                int plen = CHUNK;
                if (fin) {
                    plen = (curLen / 64 + 1) * 64;
                    plain = new byte[plen];
                    System.arraycopy(cur, 0, plain, 0, curLen);
                    plain[curLen] = (byte) 0x80;
                }
                byte[] c = ctr(i);
                out.write(run(true, key, cat(prefix, c),
                              aadOf(header, c, fin), plain, plen));
                if (fin) break;
                curLen = readFull(in, cur);
                i++;
            }
            out.flush();
            fos.getFD().sync();
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    static void decrypt(String inPath, String tmpPath, char[] pw)
            throws Exception {
        try (InputStream in = new BufferedInputStream(
                new FileInputStream(inPath), 1 << 16)) {
            byte[] header = new byte[HEADER];
            if (readFull(in, header) != HEADER
                    || !Arrays.equals(
                        Arrays.copyOfRange(header, 0, 4), MAGIC)) {
                throw new IOException("Formato no reconocido");
            }
            byte[] salt = Arrays.copyOfRange(header, 4, 20);
            byte[] prefix = Arrays.copyOfRange(header, 20, 76);
            int chunk = ByteBuffer.wrap(header, 76, 4).getInt();
            // El formato KLN2 siempre usa este tamano. No aceptar el que
            // diga la cabecera evita reservas de memoria controladas por
            // un archivo manipulado.
            if (chunk != CHUNK) {
                throw new IOException("Cabecera invalida");
            }
            byte[] key = derive(pw, salt);
            try (FileOutputStream fos = new FileOutputStream(tmpPath);
                 OutputStream out =
                     new BufferedOutputStream(fos, 1 << 16)) {
                int sz = CHUNK + MAC;
                byte[] cur = new byte[sz];
                byte[] nxt = new byte[sz];
                int curLen = readFull(in, cur);
                if (curLen == 0) {
                    throw new IOException("Archivo truncado");
                }
                long i = 0;
                while (true) {
                    int nxtLen = (curLen == sz) ? readFull(in, nxt) : 0;
                    boolean fin = nxtLen == 0;
                    if (fin && (curLen <= MAC
                            || (curLen - MAC) % 64 != 0)) {
                        throw new IOException("Archivo truncado");
                    }
                    byte[] c = ctr(i);
                    byte[] p = run(false, key, cat(prefix, c),
                                   aadOf(header, c, fin), cur, curLen);
                    if (fin) {
                        int e = p.length;
                        while (e > 0 && p[e - 1] == 0) e--;
                        if (e == 0 || p[e - 1] != (byte) 0x80) {
                            throw new IOException("Relleno invalido");
                        }
                        out.write(p, 0, e - 1);
                        break;
                    }
                    out.write(p);
                    byte[] t = cur;
                    cur = nxt;
                    nxt = t;
                    curLen = nxtLen;
                    i++;
                }
                out.flush();
                fos.getFD().sync();
            } finally {
                Arrays.fill(key, (byte) 0);
            }
        }
    }

    public static void main(String[] a) {
        char[] pw = null;
        try {
            if (a.length != 3 || !(a[0].equals("c") || a[0].equals("d"))) {
                throw new IllegalArgumentException("Uso incorrecto");
            }
            BufferedReader br = new BufferedReader(
                new InputStreamReader(System.in, StandardCharsets.UTF_8));
            String line = br.readLine();
            pw = (line == null ? "" : line).toCharArray();
            if (a[0].equals("c")) {
                encrypt(a[1], a[2], pw);
            } else {
                decrypt(a[1], a[2], pw);
            }
        } catch (Exception e) {
            System.err.println(
                "ERROR: contrasena incorrecta, archivo corrupto o "
                + "modificado, o fallo de entrada/salida.");
            System.exit(1);
        } finally {
            if (pw != null) Arrays.fill(pw, '\0');
        }
    }
}
'''


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def preparar_base():
    if os.path.islink(BASE):
        sys.exit("~/.kalyna es un enlace simbolico; no lo uso por seguridad")
    os.makedirs(BASE, mode=0o700, exist_ok=True)
    if not os.path.isdir(BASE):
        sys.exit("~/.kalyna no es una carpeta")
    try:
        os.chmod(BASE, 0o700)
    except OSError:
        pass


def preparar_jar():
    """Deja en BASE el JAR exacto esperado, verificado por SHA-256."""
    preparar_base()
    if os.path.islink(JAR):
        sys.exit("El JAR de ~/.kalyna es un enlace simbolico; no lo uso")
    if os.path.isfile(JAR) and sha256_of(JAR) == JAR_SHA256:
        return
    print("Descargando Bouncy Castle 1.87...")
    fd, tmp = tempfile.mkstemp(prefix=".bcprov-", dir=BASE)
    try:
        total = 0
        with os.fdopen(fd, "wb") as out:
            with urllib.request.urlopen(JAR_URL, timeout=30) as resp:
                while True:
                    block = resp.read(1024 * 256)
                    if not block:
                        break
                    total += len(block)
                    if total > MAX_JAR_BYTES:
                        sys.exit("La descarga del JAR es demasiado grande")
                    out.write(block)
        if sha256_of(tmp) != JAR_SHA256:
            sys.exit("El JAR descargado no coincide con el SHA-256 esperado")
        os.chmod(tmp, 0o600)
        os.replace(tmp, JAR)
        tmp = None
    finally:
        if tmp is not None and os.path.exists(tmp):
            os.unlink(tmp)


def ejecutar(modo, entrada, salida, password):
    """Compila en una carpeta temporal privada y ejecuta el cifrado.

    El resultado se escribe primero en un temporal creado con mkstemp
    (permisos 600 y nombre impredecible) en la misma carpeta que la
    salida, y solo pasa a su nombre final si todo ha ido bien y sin
    sobrescribir un archivo que haya aparecido mientras tanto.
    """
    preparar_jar()
    if shutil.which("javac") is None or shutil.which("java") is None:
        sys.exit("Necesitas Java y javac instalados")

    carpeta_salida = os.path.dirname(os.path.abspath(salida))
    fd, tmp_salida = tempfile.mkstemp(
        prefix=".kalyna-", dir=carpeta_salida)
    os.close(fd)
    try:
        with tempfile.TemporaryDirectory(
                prefix=".kalyna-build-", dir=BASE) as build:
            src = os.path.join(build, "Kalyna.java")
            with open(src, "w", encoding="utf-8") as f:
                f.write(JAVA_SRC)
            subprocess.run(
                ["javac", "-cp", JAR, "-d", build, src], check=True)
            r = subprocess.run(
                ["java", "-cp", JAR + os.pathsep + build,
                 "Kalyna", modo, entrada, tmp_salida],
                input=(password + "\n").encode("utf-8"))
            if r.returncode != 0:
                sys.exit(1)
        # Enlace duro: falla si la salida ya existe, sin sobrescribirla.
        try:
            os.link(tmp_salida, salida)
        except FileExistsError:
            sys.exit(salida + " ya existe; muevelo o borralo")
        except OSError:
            # Sistemas sin enlaces duros: comprobar y renombrar.
            if os.path.lexists(salida):
                sys.exit(salida + " ya existe; muevelo o borralo")
            os.replace(tmp_salida, salida)
            tmp_salida = None
        if tmp_salida is not None:
            os.unlink(tmp_salida)
            tmp_salida = None
        print("Creado:", salida)
    finally:
        if tmp_salida is not None and os.path.lexists(tmp_salida):
            os.unlink(tmp_salida)


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("c", "d"):
        sys.exit(__doc__)
    modo, ruta = sys.argv[1], sys.argv[2]
    if not os.path.isfile(ruta):
        sys.exit("No existe el archivo: " + ruta)
    if modo == "c":
        salida = ruta + ".enc"
    else:
        if not ruta.endswith(".enc"):
            sys.exit("El archivo debe terminar en .enc")
        salida = ruta[:-4]
    if os.path.lexists(salida):
        sys.exit(salida + " ya existe; muevelo o borralo")
    pw = getpass.getpass("Contrasena: ")
    if modo == "c":
        if len(pw) < 12:
            sys.exit("Usa una contrasena de al menos 12 caracteres")
        if getpass.getpass("Repite la contrasena: ") != pw:
            sys.exit("Las contrasenas no coinciden")
    ejecutar(modo, ruta, salida, pw)
