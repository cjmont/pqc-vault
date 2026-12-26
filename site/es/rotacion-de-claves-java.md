---
key: java-key-rotation
slug: rotacion-de-claves-java
requires: maven
headline: Rotación de claves en Java: identificadores de clave y recifrado
title: Rotación de claves en Java: identificadores y recifrado
description: Rota claves de cifrado en Java sin parar el servicio: un identificador de clave en cada registro, escritura con la clave nueva, recifrado en segundo plano y retirada.
tagline: Cómo cambiar una clave de cifrado mientras el servicio sigue funcionando, con un ejemplo completo en Java.
about: Java | https://es.wikipedia.org/wiki/Java_(lenguaje_de_programaci%C3%B3n)
---

## Qué es la rotación de claves {#what}

Rotar una clave significa que los datos nuevos se cifran con una clave nueva y que, con el tiempo, la clave antigua deja de hacer falta. Limita cuántos datos protege una sola clave y durante cuánto tiempo sirve una clave robada. También es la forma de responder cuando una clave puede haber quedado expuesta.

La rotación necesita una cosa desde el primer día: cada registro cifrado tiene que decir qué clave lo cifró. Sin eso, la única forma de cambiar la clave es parar el servicio y recifrarlo todo de una vez.

Esta página enseña el patrón con pqc-vault, que cifra con X25519 y ML-KEM-768 juntos. El patrón es el mismo con cualquier librería de cifrado.

## Paso 1: añadir la dependencia {#install}

```xml
<dependency>
  <groupId>io.github.cjmont</groupId>
  <artifactId>pqc-vault</artifactId>
  <version>{{version}}</version>
</dependency>
```

Con Gradle: `implementation("io.github.cjmont:pqc-vault:{{version}}")`. Es un solo JAR sin dependencias, para Java 8 o superior.

## Paso 2: guardar un identificador de clave con cada registro {#identifier}

Un identificador de clave es un nombre corto para un par de claves, por ejemplo el mes en que se creó. No es secreto. Va en su propia columna, junto al valor sellado:

| id | iban_key_id | iban_sealed |
| --- | --- | --- |
| 1 | 2026-01 | (bytes) |
| 2 | 2026-01 | (bytes) |
| 3 | 2027-01 | (bytes) |

Para leer una fila, el servicio busca la clave secreta que la fila nombra. Para escribir, usa la clave vigente.

## Paso 3: rotar sin parar {#rotate}

El programa siguiente es la vida completa de una rotación, con una lista en memoria en lugar de una tabla: escribir con la primera clave, añadir una segunda, seguir leyendo las filas antiguas, recifrarlas y retirar la primera clave.

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class RotarClaves {
    // Una fila de la tabla: a dónde pertenece el valor, qué clave lo selló y el valor sellado.
    static final class Fila {
        final String lugar;
        String idClave;
        byte[] sellado;

        Fila(String lugar, String idClave, byte[] sellado) {
            this.lugar = lugar;
            this.idClave = idClave;
            this.sellado = sellado;
        }
    }

    static final Map<String, byte[]> clavesPublicas = new HashMap<>();
    static final Map<String, byte[]> clavesSecretas = new HashMap<>();
    static String vigente;

    static void anadirClave(String idClave) {
        KeyPair claves = PqcVault.generateKeypair();
        clavesPublicas.put(idClave, claves.publicKey());
        clavesSecretas.put(idClave, claves.secretKey());
        vigente = idClave;
    }

    // Los datos nuevos se sellan siempre con la clave vigente.
    static Fila escribir(String lugar, String texto) {
        byte[] sellado = PqcVault.seal(
                texto.getBytes(StandardCharsets.UTF_8),
                clavesPublicas.get(vigente),
                lugar.getBytes(StandardCharsets.UTF_8));
        return new Fila(lugar, vigente, sellado);
    }

    // Una fila se abre con la clave que nombra.
    static String leer(Fila fila) {
        byte[] claveSecreta = clavesSecretas.get(fila.idClave);
        if (claveSecreta == null) {
            throw new IllegalStateException("la clave " + fila.idClave + " no está disponible");
        }
        byte[] abierto = PqcVault.open(fila.sellado, claveSecreta, fila.lugar.getBytes(StandardCharsets.UTF_8));
        return new String(abierto, StandardCharsets.UTF_8);
    }

    // Abre con la clave antigua y vuelve a sellar con la vigente.
    static void resellar(Fila fila) {
        if (!fila.idClave.equals(vigente)) {
            Fila nueva = escribir(fila.lugar, leer(fila));
            fila.idClave = nueva.idClave;
            fila.sellado = nueva.sellado;
        }
    }

    public static void main(String[] args) {
        List<Fila> tabla = new ArrayList<>();

        anadirClave("2026-01");
        tabla.add(escribir("clientes/1/iban", "ES9121000418450200051332"));
        tabla.add(escribir("clientes/2/iban", "ES7921000813610123456789"));

        // Día de la rotación. Las filas nuevas usan la clave nueva y las antiguas se siguen abriendo.
        anadirClave("2027-01");
        tabla.add(escribir("clientes/3/iban", "ES1000492352082414205416"));
        System.out.println(tabla.get(0).idClave + " " + leer(tabla.get(0))); // 2026-01 ES9121000418450200051332
        System.out.println(tabla.get(2).idClave); // 2027-01

        // En segundo plano, al ritmo que sea: recifrar las filas de la clave antigua.
        for (Fila fila : tabla) {
            resellar(fila);
        }
        System.out.println(tabla.get(0).idClave + " " + leer(tabla.get(0))); // 2027-01 ES9121000418450200051332

        // Cuando ninguna fila nombra la clave antigua, retírala y sobrescribe la mitad secreta.
        clavesPublicas.remove("2026-01");
        Arrays.fill(clavesSecretas.remove("2026-01"), (byte) 0);
        System.out.println(clavesSecretas.keySet()); // [2027-01]
        System.out.println(leer(tabla.get(1))); // ES7921000813610123456789
    }
}
```

En un servicio real los dos mapas salen de un gestor de secretos y la tabla es una base de datos, pero los pasos son estos cuatro:

1. **Añade la clave nueva** a todas las instancias, primero como clave que se puede leer y después como la vigente. Una instancia que todavía no conoce la clave nueva no puede leer las filas escritas por una que sí la conoce.
2. **Escribe con la clave nueva.** Desde ese momento ningún dato nuevo depende de la clave antigua.
3. **Recifra las filas antiguas** por lotes. Cada fila se abre y se vuelve a sellar, y su identificador se actualiza en la misma transacción.
4. **Retira la clave antigua** cuando una consulta confirme que ninguna fila la nombra.

## Qué protege el recifrado y qué no {#limits}

Recifrar protege las filas de la base de datos de ahora en adelante: quien consiga la clave antigua más tarde no encuentra ahí nada que esa clave abra.

No alcanza a las copias que ya existen. Una copia de seguridad hecha antes de la rotación, o una copia que un atacante ya hizo, se sigue abriendo con la clave antigua. Eso tiene dos consecuencias:

- **Destruye la clave secreta antigua** cuando nada la necesite. Eso es lo que vuelve ilegibles las copias antiguas.
- **Revisa primero tus copias de seguridad.** Una copia sellada con una clave que se destruyó no se puede restaurar. Conserva la clave antigua mientras necesites las copias que dependen de ella, o recifra también esas copias.

El mismo razonamiento está detrás de la migración postcuántica. Los datos que se cifraron con un intercambio de claves clásico y se copiaron siguen expuestos a una futura computadora cuántica, por mucho que la base de datos se recifre después. Cuanto antes se escriban los datos nuevos con una clave híbrida, menos datos quedan en esa situación. [Migración postcuántica]({{page:migration}}) trata los plazos y los pasos.

## Rotar claves de firma {#signing}

Una clave de firma se rota igual, con una diferencia: las firmas antiguas tienen que seguir verificándose. El mensaje lleva el identificador de la clave que lo firmó y quien verifica conserva las claves públicas que todavía acepta.

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

public class RotarClavesDeFirma {
    // Las claves públicas que acepta quien verifica, por identificador.
    static final Map<String, byte[]> aceptadas = new HashMap<>();

    static boolean verificar(String idClave, byte[] mensaje, byte[] firma) {
        byte[] clavePublica = aceptadas.get(idClave);
        return clavePublica != null && PqcVault.verify(mensaje, firma, clavePublica);
    }

    public static void main(String[] args) {
        byte[] mensaje = "factura 2291 total 480.00".getBytes(StandardCharsets.UTF_8);

        KeyPair primera = PqcVault.generateSigningKeypair();
        aceptadas.put("firma-2026", primera.publicKey());
        byte[] firmaAntigua = PqcVault.sign(mensaje, primera.secretKey());

        // Rotación: quien firma pasa a una clave nueva. Quien verifica acepta las dos durante un tiempo.
        KeyPair segunda = PqcVault.generateSigningKeypair();
        aceptadas.put("firma-2027", segunda.publicKey());
        byte[] firmaNueva = PqcVault.sign(mensaje, segunda.secretKey());

        System.out.println(verificar("firma-2026", mensaje, firmaAntigua)); // true
        System.out.println(verificar("firma-2027", mensaje, firmaNueva)); // true

        // Cuando las firmas de la clave antigua ya no deban aceptarse, quítala.
        aceptadas.remove("firma-2026");
        System.out.println(verificar("firma-2026", mensaje, firmaAntigua)); // false
    }
}
```

Quien firma destruye la clave secreta antigua en cuanto cambia. Quien verifica decide durante cuánto tiempo sigue aceptando la clave pública antigua.

## Antes de producción {#production}

- **Decide el esquema de identificadores una sola vez.** Una fecha o un contador bastan. Nunca reutilices un identificador para una clave distinta.
- **Mantén las claves fuera de la base de datos** que guarda los datos. Un gestor de secretos o un servicio de gestión de claves las guarda, y da a cada servicio solo lo que necesita.
- **Da a quienes escriben solo la clave pública.** Un servicio que solo escribe nunca necesita una clave secreta, ni antes ni después de una rotación.
- **Ensaya una rotación** antes de necesitarla. La primera rotación hecha bajo presión es la que sale mal.
- **Rota de inmediato ante una sospecha.** Si una clave secreta puede haber quedado expuesta, rota y recifra enseguida, y trata como divulgados los datos que se podían leer con esa clave.

## Preguntas frecuentes {#faq}

### ¿Cómo roto una clave de cifrado en Java?

Guarda un identificador de clave junto a cada registro cifrado. Añade el nuevo par de claves, cifra con él los datos nuevos, sigue descifrando los registros antiguos con la clave que nombran, recífralos en segundo plano y retira la clave antigua cuando ningún registro la nombre.

### ¿Tengo que recifrarlo todo cuando roto?

No de una vez. Los datos nuevos usan la clave nueva desde el primer momento, y los registros antiguos pueden recifrarse por lotes mientras el servicio funciona. La clave antigua hace falta hasta que se termine el último.

### ¿Cada cuánto hay que rotar las claves de cifrado?

No hay un número único. Fija un periodo en tu política de seguridad y rota antes siempre que una clave pueda haber quedado expuesta o se vaya alguien que tenía acceso a ella. NIST SP 800-57 trata cuánto tiempo debe estar en uso una clave.

### ¿Rotar las claves protege los datos que ya se copiaron?

No. Una copia hecha antes de la rotación se sigue abriendo con la clave antigua. Destruir la clave secreta antigua es lo que protege esas copias, una vez que nada legítimo dependa de ella.

### ¿Puedo rotar sin parar el servicio?

Sí. Despliega la clave nueva en todas las instancias primero como legible, conviértela después en la vigente y recifra en segundo plano. En ningún momento hay un registro que las instancias en marcha no puedan leer.

## Fuentes {#sources}

- NIST, [SP 800-57 Part 1 Rev. 5: Recommendation for Key Management](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)
- NIST, [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
- [Documentación de pqc-vault]({{page:index}}): la API completa, los tamaños y los códigos de error
- [Encriptación postcuántica en Java]({{page:java-tutorial}}): el tutorial paso a paso de toda la librería
