"""
WebShield AI - Demo Vulnerable Test Lab (Local Educational Target)
Provides a realistic, self-contained test target running on port 5001
for viva demonstrations, testing, and evaluation.
"""

from flask import Flask, request, make_response, render_template_string

lab_app = Flask(__name__)

BASE_LAYOUT = """
<!DOCTYPE html>
<html>
<head>
    <title>{{ title }} - Vulnerable Demo Lab</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 2rem; }
        .container { max-width: 800px; margin: 0 auto; background: #1e293b; padding: 2rem; border-radius: 8px; border: 1px solid #334155; }
        nav { margin-bottom: 2rem; padding-bottom: 1rem; border-bottom: 1px solid #334155; }
        nav a { color: #38bdf8; margin-right: 1.25rem; text-decoration: none; font-weight: 500; }
        nav a:hover { text-decoration: underline; }
        input, textarea, button { display: block; width: 100%; box-sizing: border-box; margin-top: 0.5rem; margin-bottom: 1rem; padding: 0.75rem; border-radius: 4px; border: 1px solid #475569; background: #0f172a; color: #fff; }
        button { background: #0284c7; color: white; font-weight: bold; cursor: pointer; border: none; }
        button:hover { background: #0369a1; }
        table { width: 100%; border-collapse: collapse; margin-top: 1rem; }
        th, td { text-align: left; padding: 0.75rem; border-bottom: 1px solid #334155; }
        .badge { background: #e0f2fe; color: #0369a1; padding: 0.2rem 0.6rem; border-radius: 9999px; font-size: 0.8rem; }
        .alert-error { background: #450a0a; color: #fca5a5; padding: 1rem; border-radius: 4px; border: 1px solid #991b1b; }
    </style>
</head>
<body>
<div class="container">
    <nav>
        <a href="/">Home</a>
        <a href="/login">Login</a>
        <a href="/register">Register</a>
        <a href="/search">Search</a>
        <a href="/contact">Contact</a>
        <a href="/products">Products</a>
        <a href="/about">About Us</a>
    </nav>
    {{ content | safe }}
</div>
</body>
</html>
"""

def add_demo_headers_and_cookies(response):
    # Intentionally missing HSTS, CSP, X-Frame-Options, X-Content-Type-Options
    response.headers["Server"] = "Apache/2.4.41 (Ubuntu)"
    response.headers["X-Powered-By"] = "PHP/7.4.3"
    # Cookie missing HttpOnly, Secure, and SameSite
    response.set_cookie("session_token", "abc123demo_unprotected_cookie", httponly=False, secure=False)
    return response

@lab_app.route("/")
def index():
    content = """
    <h1>WebShield AI Demonstration Target Lab</h1>
    <p>This is a safe, locally hosted deliberately insecure web application designed to demonstrate the full capabilities of the WebShield AI Dynamic Vulnerability Assessment Platform.</p>
    <ul>
        <li><strong>/login</strong>: Authentication endpoint (Missing CSRF, insecure cookie attributes)</li>
        <li><strong>/search</strong>: Search form with unescaped reflected input</li>
        <li><strong>/contact</strong>: Contact and feedback submission form</li>
        <li><strong>/products</strong>: Catalog with parameter handling SQLite error simulation</li>
        <li><strong>/about</strong>: Informational content page</li>
    </ul>
    """
    resp = make_response(render_template_string(BASE_LAYOUT, title="Home", content=content))
    return add_demo_headers_and_cookies(resp)

@lab_app.route("/login", methods=["GET", "POST"])
def login():
    msg = ""
    if request.method == "POST":
        u = request.form.get("username", "")
        msg = f"<p style='color:#4ade80;'>Submitted login request for {u}</p>"
    content = f"""
    <h1>User Login Portal</h1>
    <p>Please enter your credentials to authenticate.</p>
    {msg}
    <form action="/login" method="POST">
        <label>Username / Email</label>
        <input type="text" name="username" placeholder="admin@example.com" required>
        <label>Password</label>
        <input type="password" name="password" placeholder="••••••••" required>
        <button type="submit">Sign In</button>
    </form>
    """
    resp = make_response(render_template_string(BASE_LAYOUT, title="Login", content=content))
    return add_demo_headers_and_cookies(resp)

@lab_app.route("/register", methods=["GET", "POST"])
def register():
    content = """
    <h1>Create New Account</h1>
    <form action="/register" method="POST">
        <label>Full Name</label>
        <input type="text" name="fullname" required>
        <label>Email Address</label>
        <input type="email" name="email" required>
        <label>Choose Password</label>
        <input type="password" name="password" required>
        <label>Confirm Password</label>
        <input type="password" name="confirm_password" required>
        <button type="submit">Register Account</button>
    </form>
    """
    resp = make_response(render_template_string(BASE_LAYOUT, title="Register", content=content))
    return add_demo_headers_and_cookies(resp)

@lab_app.route("/search")
def search():
    q = request.args.get("q", "")
    reflection = ""
    if q:
        # Deliberately reflecting input directly into HTML without escaping
        reflection = f"<h3>Search Results for: {q}</h3><p>No records matched your query.</p>"
    content = f"""
    <h1>Search Knowledge Base</h1>
    <form action="/search" method="GET">
        <input type="text" name="q" value="{q}" placeholder="Type search keywords...">
        <button type="submit">Search</button>
    </form>
    {reflection}
    """
    resp = make_response(render_template_string(BASE_LAYOUT, title="Search", content=content))
    return add_demo_headers_and_cookies(resp)

@lab_app.route("/contact", methods=["GET", "POST"])
def contact():
    msg = ""
    if request.method == "POST":
        msg = "<p style='color:#4ade80;'>Thank you for your feedback!</p>"
    content = f"""
    <h1>Contact & Support</h1>
    {msg}
    <form action="/contact" method="POST">
        <label>Name</label>
        <input type="text" name="sender_name" required>
        <label>Email</label>
        <input type="email" name="sender_email" required>
        <label>Your Message / Inquiry</label>
        <textarea name="message" rows="4" required></textarea>
        <button type="submit">Send Message</button>
    </form>
    """
    resp = make_response(render_template_string(BASE_LAYOUT, title="Contact", content=content))
    return add_demo_headers_and_cookies(resp)

@lab_app.route("/products")
def products():
    cat = request.args.get("category", "")
    err_div = ""
    if "'" in cat:
        # Deliberately simulate raw SQL error leakage when single quote is provided
        err_div = """
        <div class="alert-error">
            <strong>Database Error:</strong> unrecognized token: "'" near line 1 in SELECT * FROM products WHERE category = ''';
        </div>
        """
    content = f"""
    <h1>Product Catalog</h1>
    <form action="/products" method="GET">
        <input type="text" name="category" value="{cat}" placeholder="Filter by category (e.g. electronics)...">
        <button type="submit">Filter Catalog</button>
    </form>
    {err_div}
    <table>
        <thead>
            <tr><th>ID</th><th>Product Name</th><th>Category</th><th>Price</th></tr>
        </thead>
        <tbody>
            <tr><td>101</td><td>Network Switch Pro</td><td>Hardware</td><td>$299.00</td></tr>
            <tr><td>102</td><td>Security Gateway 5G</td><td>Firewall</td><td>$849.00</td></tr>
            <tr><td>103</td><td>Encrypted SSD 2TB</td><td>Storage</td><td>$189.00</td></tr>
        </tbody>
    </table>
    """
    resp = make_response(render_template_string(BASE_LAYOUT, title="Products", content=content))
    return add_demo_headers_and_cookies(resp)

@lab_app.route("/about")
def about():
    content = """
    <h1>About Our Engineering Team</h1>
    <p>This application was developed as an educational target to evaluate automated web security assessment platforms.</p>
    <p>Modern applications require thorough dynamic security analysis to identify architectural vulnerabilities before malicious actors can exploit them.</p>
    <p>Security best practices mandate proper HTTP defense-in-depth headers, cookie protections, anti-CSRF measures, and strict input validation across all interfaces.</p>
    """
    resp = make_response(render_template_string(BASE_LAYOUT, title="About", content=content))
    return add_demo_headers_and_cookies(resp)

if __name__ == "__main__":
    print("[*] Starting WebShield AI Demo Vulnerable Test Lab on http://127.0.0.1:5001")
    lab_app.run(host="127.0.0.1", port=5001, debug=False)
