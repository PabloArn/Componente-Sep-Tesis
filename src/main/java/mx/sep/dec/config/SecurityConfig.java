package mx.sep.dec.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Aquí configuro la seguridad base de mi API siguiendo las recomendaciones de OWASP.
 */
@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        // Aquí apago CSRF y sesiones porque mi componente funciona como una API REST sin estado
        http
            .csrf(csrf -> csrf.disable())
            .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            // Aquí activo las cabeceras de seguridad básicas en todas las respuestas (OWASP ASVS V14.4)
            .headers(headers -> headers
                .contentTypeOptions(Customizer.withDefaults())
                .frameOptions(frame -> frame.deny())
                .cacheControl(Customizer.withDefaults())
            )
            // Aquí dejo entrar las rutas de salud, Swagger y mis endpoints SEP (donde yo mismo valido la llave y la IPES)
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/actuator/health", "/swagger-ui/**", "/swagger-ui.html", "/v3/api-docs/**").permitAll()
                .requestMatchers("/api/v1/sep/**").permitAll()
                .anyRequest().denyAll()
            );

        return http.build();
    }
}
