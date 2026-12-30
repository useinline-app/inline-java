package app.useinline.guard;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Optional;

/**
 * The guard as a servlet filter, for Spring Boot 3 and newer, Tomcat 10 and newer, Jetty 11 and newer, and everything else that
 * uses {@code jakarta.servlet}. For older servers there is {@link app.useinline.guard.javax.InlineFilter}. Put it before your
 * other filters.
 */
public class InlineFilter implements Filter {
    private final InlineGuard guard;

    /**
     * Makes a filter.
     *
     * @param guard decides who may go on
     */
    public InlineFilter(InlineGuard guard) {
        this.guard = guard;
    }

    @Override
    public void doFilter(ServletRequest anyRequest, ServletResponse anyResponse, FilterChain chain) throws IOException, ServletException {
        if (anyRequest instanceof HttpServletRequest && anyRequest.getDispatcherType() == DispatcherType.REQUEST) {
            HttpServletRequest request = (HttpServletRequest) anyRequest;
            // Over HTTP/2 a browser may send its cookies in several headers.
            Optional<InlineGuard.Answer> answer = guard.check(request.getMethod(), request.getRequestURI(), request.getQueryString(), name ->
                name.equals("Cookie") && request.getHeader(name) != null ? String.join("; ", Collections.list(request.getHeaders(name))) : request.getHeader(name), request.getRemoteAddr());
            if (answer.isPresent()) {
                HttpServletResponse response = (HttpServletResponse) anyResponse;
                response.setStatus(answer.get().status());
                answer.get().headers().forEach(response::addHeader);
                // It is all ASCII.
                // Not print(), which fails on letters outside Latin.
                response.getOutputStream().write(answer.get().body().getBytes(StandardCharsets.UTF_8));
                return;
            }
            long from = System.nanoTime();
            int status = 500;
            try {
                chain.doFilter(anyRequest, anyResponse);
                status = ((HttpServletResponse) anyResponse).getStatus();
            } finally {
                // An answer that comes later, from another thread, can't be timed here.
                if (!request.isAsyncStarted()) guard.answered(request.getMethod(), request.getRequestURI(), request::getHeader, status, (System.nanoTime() - from) / 1_000_000);
            }
            return;
        }
        chain.doFilter(anyRequest, anyResponse);
    }
}
