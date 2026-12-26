# Inline Guard for Java

Keeps an [Inline](https://useinline.app) waiting room in front of your pages and APIs. Visitors without a pass go to the waiting room, and the ones who have waited come through. Passes are checked on your own server, so people who were let in are not slowed down.

Works with Spring Boot, Tomcat, Jetty and other Java servers, on Java 11 and newer. No dependencies.

```kotlin
implementation("app.useinline:inline-guard:0.2.0")
```

```xml
<dependency>
  <groupId>app.useinline</groupId>
  <artifactId>inline-guard</artifactId>
  <version>0.2.0</version>
</dependency>
```

You need your waiting room's ID and secret, from its Developers tab in the dashboard. Keep the secret on your server.

## Spring Boot

```java
@Configuration
public class WaitingRoom {
    @Bean
    public FilterRegistrationBean<InlineFilter> inline() {
        InlineGuard guard = InlineGuard.forRoom("YOUR_ID")
            .secret(System.getenv("INLINE_SECRET"))
            .match("/checkout/*")
            .build();
        FilterRegistrationBean<InlineFilter> filter = new FilterRegistrationBean<>(new InlineFilter(guard));
        filter.setOrder(Ordered.HIGHEST_PRECEDENCE);
        return filter;
    }
}
```

There are two filters with the same name:

| Import | For |
| --- | --- |
| `app.useinline.guard.InlineFilter` | Spring Boot 3 and newer, Tomcat 10 and newer, Jetty 11 and newer (`jakarta.servlet`) |
| `app.useinline.guard.javax.InlineFilter` | Spring Boot 2, Tomcat 9, Jetty 10 (`javax.servlet`) |

## Tomcat, Jetty and other servlet servers

```java
@WebFilter(urlPatterns = "/*", asyncSupported = true)
public class WaitingRoom extends InlineFilter {
    public WaitingRoom() {
        super(InlineGuard.forRoom("YOUR_ID").secret(System.getenv("INLINE_SECRET")).match("/checkout/*").build());
    }
}
```

## Servers without servlets

Ask the guard before you answer a request. It can wait for Inline for a moment, so don't call it on an event loop.

```java
Optional<InlineGuard.Answer> answer = guard.check(rawPath, rawQuery, name -> request.header(name));
// Empty: show the page. Otherwise send its status(), headers() and body() instead.
```

Give it the path and query as the visitor sent them, not decoded.

## How fast your site answers

With advanced usage, people are also let in at a pace that follows how fast your pages are for real visitors. The filters tell your waiting room by themselves, every few seconds. Without servlets, call `guard.answered(method, rawPath, name -> request.header(name), status, millis)` after each answer. It counts protected pages only, and sends nothing about your visitors.

## Options

| Option | Meaning |
| --- | --- |
| `forRoom` | Your waiting room's ID |
| `secret` | Your waiting room's secret |
| `match` | Paths to protect. Everything, if left out |
| `except` | Paths to leave alone, such as `/health` or `/assets/*` |
| `holdWhenDown` | Holds new visitors when the waiting room can't be reached. Without it they are let through |
| `origin` | Your public address, such as `https://shop.example.com`, for when a proxy in front of your server changes the one it sees |

More in the [guide](https://useinline.app/docs/snippets).

## Help

The tests that run it against a real waiting room are in our own repository. Tell us about problems at contact@useinline.app.
