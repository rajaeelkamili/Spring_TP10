package ma.fstg.security.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Configuration centrale de Spring Security.
 *
 * Rôles définis en mémoire :
 *   - admin / 1234  → ROLE_ADMIN
 *   - user  / 1111  → ROLE_USER
 *
 * Règles d'accès :
 *   - /login, /css/**          → public (pas d'authentification requise)
 *   - /admin/**                → ADMIN uniquement
 *   - /user/**                 → USER ou ADMIN
 *   - tout le reste            → authentification obligatoire
 */
@Configuration
public class SecurityConfig {

    // ------------------------------------------------------------------ //
    //  Utilisateurs en mémoire (UserDetailsService)                       //
    // ------------------------------------------------------------------ //

    @Bean
    public UserDetailsService userDetailsService() {

        UserDetails admin = User.withUsername("admin")
                .password("{noop}1234")   // {noop} = pas de hachage (TP uniquement)
                .roles("ADMIN")
                .build();

        UserDetails user = User.withUsername("user")
                .password("{noop}1111")
                .roles("USER")
                .build();

        return new InMemoryUserDetailsManager(admin, user);
    }

    // ------------------------------------------------------------------ //
    //  Chaîne de filtres de sécurité (SecurityFilterChain)                //
    // ------------------------------------------------------------------ //

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {

        http
            // 1. Règles d'autorisation par URL
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/login", "/css/**").permitAll()
                .requestMatchers("/admin/**").hasRole("ADMIN")
                .requestMatchers("/user/**").hasAnyRole("USER", "ADMIN")
                .anyRequest().authenticated()
            )

            // 2. Formulaire de connexion personnalisé
            .formLogin(form -> form
                .loginPage("/login")                    // Page affichée à l'utilisateur
                .loginProcessingUrl("/authenticate")    // URL POST traitée par Spring (pas de contrôleur nécessaire)
                .defaultSuccessUrl("/home", true)       // Redirection après succès
                .failureUrl("/login?error=true")        // Redirection après échec
                .permitAll()
            )

            // 3. Déconnexion
            .logout(logout -> logout
                .logoutUrl("/logout")
                .logoutSuccessUrl("/login?logout=true")
                .invalidateHttpSession(true)
                .deleteCookies("JSESSIONID")
                .permitAll()
            );

        return http.build();
    }
}
