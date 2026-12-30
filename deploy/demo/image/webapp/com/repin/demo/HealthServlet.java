package com.repin.demo;

import java.io.IOException;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

public class HealthServlet extends HttpServlet {

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        resp.setContentType("text/plain;charset=UTF-8");
        resp.setStatus(HttpServletResponse.SC_OK);
        resp.getWriter().printf(
                "OK%njava.version=%s%ncatalina.home=%s%ncatalina.base=%s%n",
                System.getProperty("java.version"),
                System.getenv("CATALINA_HOME"),
                System.getenv("CATALINA_BASE"));
    }
}
