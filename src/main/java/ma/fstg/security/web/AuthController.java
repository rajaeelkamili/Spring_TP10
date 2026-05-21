package ma.fstg.security.web;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * Contrôleur de présentation.
 * Chaque méthode renvoie le nom du template Thymeleaf correspondant.
 * Spring Security gère le contrôle d'accès (voir SecurityConfig).
 */
@Controller
public class AuthController {

    /** Page de connexion – accessible à tous */
    @GetMapping("/login")
    public String login() {
        return "login";
    }

    /** Page d'accueil – accessible après authentification */
    @GetMapping("/home")
    public String home(Model model) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        model.addAttribute("username", auth.getName());
        model.addAttribute("roles", auth.getAuthorities());
        return "home";
    }

    /** Tableau de bord Admin – ADMIN uniquement (contrôlé par SecurityConfig) */
    @GetMapping("/admin/dashboard")
    public String adminDashboard(Model model) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        model.addAttribute("username", auth.getName());
        return "admin-dashboard";
    }

    /** Tableau de bord Utilisateur – USER ou ADMIN */
    @GetMapping("/user/dashboard")
    public String userDashboard(Model model) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        model.addAttribute("username", auth.getName());
        return "user-dashboard";
    }
}
