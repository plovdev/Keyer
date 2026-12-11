# Keyer

**Keyer** — это современная и легковесная библиотека для работы с системными хранилищами паролей напрямую из Java.

![Java Version](https://img.shields.io/badge/Java%2025-green)
![License](https://img.shields.io/badge/Public%20Domain-blue)
![Native](https://img.shields.io/badge/Project%20Panama-red)

## Features

- **Project Panama** — максимальная производительность нативных вызовов без тяжёлых зависимостей.
- **Security-first** — работа с секретами через `char[]` и `byte[]` для минимизации следов в памяти JVM.
- **Cross-platform** — единый интерфейс для macOS, Windows и Linux.
- **Minimum Dependencies, Maximum Value** — только JSpecify, SLF4J и JUnit.

## Доступно на Maven Central

```xml

<dependency>
    <groupId>io.github.plovdev</groupId>
    <artifactId>keyer</artifactId>
    <version>1.9-beta</version> <!-- Latest version -->
</dependency>
```

И Gradle:

```groovy
implementation("io.github.plovdev:keyer:1.9-beta")
```

## Быстрый старт

### Инициализация

Библиотека автоматически определит вашу ОС и выберет нужную реализацию:

```java
public class KeyerTest {
    static void main() {
        // Get Keychain instance
        Keychain keychain = Keychain.getKeychain("MyAwesomeApp");
        // Or now, you can use classes to get keychain instance:
        Keychain newKeychain = Keychain.getKeychain(KeyerTest.class); // It's cool, isn't it?

        keychain.setPassword("alias", "123".toCharArray()); // Set password
        char[] password = keychain.getPassword("alias"); // Get password

        // Now, you can use 'raw passwords':
        keychain.setPassword("alias-raw", "123".getBytes()); // Set raw password
        byte[] rawPassword = keychain.getRawPassword("alias-raw"); // Get raw password
    }
}
```

## Chars Encodings

При работе с `get/setPassword` через стандартные методы _Keychain_, используется кодировка _UTF-16LE_.
Это значит, что вам **необходимо** будет сохранять все пароли в _UTF-16LE_. **ЕСЛИ** вы потом будете читать их через
`getPassword`,
так как он **конвертирует массив байт** в **массив символов** в кодировке _UTF-16LE_.

При полной работе с `raw` паролями(массивами байт) вы **сами решаете** какую кодировку выбрать, если она вам нужна.
Однако, при _декодировании_ raw пароля, прочитанного через `getRawPassword`, необходимо **учитывать ту же кодировку**,
что
использовалась при **сохранении**.

### Пример

```java
public class KeyerEncodingTest {
    private static final Keychain keychain = Keychain.getKeychain(KeyerEncodingTest.class);
    private static final String APP = "APP";

    public static void processPassword(String password) {
        byte[] raw = password.getBytes(StandardCharsets.UTF_16LE);
        keychain.setPassword(APP, raw);

        char[] chars = keychain.getPassword(APP);
        String restored = new String(chars); // == password

        // Чтение через getRawPassword - декодируем той же кодировкой
        byte[] rawRead = keychain.getRawPassword(APP);
        String restored2 = new String(rawRead, StandardCharsets.UTF_16LE);
    }
}
```

## Changelog

### Что нового в весрии 1.9(beta)?

- В версии **1.9** наконец то появилась полная поддержка Linux через `libsecret`.
- Появились методы `aliases` и `deleteService`, для работы с самим сервисом по _appId_.
- Keyer теперь является **модульной библиотекой** - _JPMS_ module `plovdev.keyer`.
- А так же теперь можно настроить _заголовок и подпись_ в диалоге ввода пароля на Windows.

## Windows кастомизация диалога

Вы можете настроить заголовок и подпись диалога через файл ресурсов `wcm-verify-dialog.config`

```properties
dialog.title=MyApp
dialog.caption=Enter password
```

Подробнее в examples.

### Что нового в версии 1.8?

В версии **1.8** добавилась поддержка нового `AuthorizationMethod` - разблокировка по паролю.
Теперь при сохранении пароля с `AuthMethod == PASSWORD` Keyer _запомнит_, что нужно проверить пароль.
При получении пароля из [WCM](https://support.microsoft.com/ru-ru/windows/security/credential-manager-in-windows)
произойдет проверка и пользователя попросят ввести пароль от его учетки.

### macOS

В mac-реализации были **проведены улучшения** в работе с методами авторизации, но там своя специфика, и без платных
`entitlement` **я не могу нормально протестить**.

### General

Был проведен **рефакторинг** и **улучшение** кода, оптимизированы некоторые моменты.
Так же проект **дополнился новыми тестами**.

### See also /examples and /tests

[![Examples](https://img.shields.io/badge/Examples-blue)](https://github.com/plovdev/Keyer/tree/main/example/java/example/plovdev/keyer)
[![Tests](https://img.shields.io/badge/Tests-green)](https://github.com/plovdev/Keyer/tree/main/src/test/java/test/plovdev/keyer)

## Тесты Keyer

Keyer тестируется через GitHub Actions при каждом пуше в тег.
Тестируются следующие платформы:

- macOS 15
- macOS 26
- Windows Server 2022
- Windows Server 2025
- Windows 11
- Ubuntu Latest
- Ubuntu 24.04 Arm64

![MAC](https://img.shields.io/badge/MAC-red)
![WINDOWS](https://img.shields.io/badge/WINDOWS-blue)
![LINUX](https://img.shields.io/badge/LINUX-yellow)

Локально тестируется на реальном железе:

- macOS 10.15 (MacBook Air A1466, x86_64, Intel Core i7, 8GB DDR3)
- Windows 10 Bootcamp (MacBook Air A1466, x86_64, Intel Core i7, 8GB DDR3)
- Windows 11 (Gigabyte B450M, x64, AMD Ryzen 5 3600, 16GB DDR4)
- Debian 13 (P5GPL-X SE, x86_64, Intel Pentium 4 524, 2GB DDR-400)
- Arch Linux 7.3.7 (Aspire A315-21, x86_64, AMD A6-9220e, 4GB DDR3)

Все тесты успешно проходят. Если вы обнаружите ошибку, пожалуйста, сообщите о ней
в [Issues](https://github.com/plovdev/Keyer/issues).

Также, начиная с версии 1.7-beta Keyer проверяется Qodana.

### Тестирование на Unix-подобных системах

С версии 1.9 Keyer стабильно работает на Linux системах, и со временем это будет еще стабильнее и больше поддержки.

## Пару слов о дистрибуции приложений с Keyer

При упаковке вашего приложения, например через `jpackage`, не забудьте отдельный **образ JRE**.
Это поможет **сократить вес приложения** в разы, и изолирует процесс от _несанкционированного_ доступа других процессов,
которые используют **общую Java**.

### License

Keyer выпускается под [The Unlicense](https://unlicense.org).
Пользуйтесь на здоровье!

> Не забудьте добавить `--enable-native-access=plovdev.keyer` в **VM-OPTIONS**