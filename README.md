<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:701a75,50:c026d3,100:fb7185&height=210&section=header&text=Blogzz&fontSize=46&fontColor=ffffff&fontAlignY=38&desc=Multi-User%20Flask%20Blogging%20Platform%20with%20Profiles%20and%20Avatars&descAlignY=62&descSize=17&animation=fadeIn" width="100%" alt="Blogzz Banner" />
  <p>
    <img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=600&size=16&duration=3000&pause=1000&color=F472B6&center=true&vCenter=true&width=760&height=34&lines=Multi-User+Publishing+with+Flask-Login+and+CSRF+Protection;Selectable+User+Avatars+and+Author-Guarded+CRUD+Posts;Paginated+Community+Feeds+and+Profile+Dashboards" alt="Animated Highlights" />
  </p>


<br />

<!-- Tech Stack Badges -->
<p>
  <img src="https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python" />
  <img src="https://img.shields.io/badge/Flask-Web%20Framework-000000?style=for-the-badge&logo=flask&logoColor=white" alt="Flask" />
  <img src="https://img.shields.io/badge/Flask--Login-Auth-C026D3?style=for-the-badge&logo=keycdn&logoColor=white" alt="Flask-Login" />
  <img src="https://img.shields.io/badge/Flask--WTF-CSRF%20Forms-9333EA?style=for-the-badge&logo=letsencrypt&logoColor=white" alt="Flask-WTF" />
  <img src="https://img.shields.io/badge/SQLite-SQLAlchemy-003B57?style=for-the-badge&logo=sqlite&logoColor=white" alt="SQLite" />
  <img src="https://img.shields.io/badge/Bootstrap-5.1-7952B3?style=for-the-badge&logo=bootstrap&logoColor=white" alt="Bootstrap 5" />
</p>

<!-- GitHub Dynamic Badges -->
<p>
  <a href="https://github.com/j-pushkaraj/Blogzz/stargazers"><img src="https://img.shields.io/github/stars/j-pushkaraj/Blogzz?style=for-the-badge&color=c026d3&logo=github" alt="GitHub Stars" /></a>
  <a href="https://github.com/j-pushkaraj/Blogzz/network/members"><img src="https://img.shields.io/github/forks/j-pushkaraj/Blogzz?style=for-the-badge&color=db2777&logo=git" alt="GitHub Forks" /></a>
  <img src="https://img.shields.io/github/repo-size/j-pushkaraj/Blogzz?style=for-the-badge&color=fb7185&logo=files&logoColor=white" alt="Repo Size" />
  <img src="https://img.shields.io/github/last-commit/j-pushkaraj/Blogzz?style=for-the-badge&color=701a75&logo=clockify&logoColor=white" alt="Last Commit" />
</p>

<!-- Quick Navigation -->
<p>
  <a href="#overview">Overview</a> •
  <a href="#features">Features</a> •
  <a href="#architecture">Architecture</a> •
  <a href="#tech-stack">Tech Stack</a> •
  <a href="#getting-started">Getting Started</a> •
  <a href="#routes--models">Routes</a> •
  <a href="#project-structure">Structure</a>
</p>

</div>

<div align="center">
  <img src="https://raw.githubusercontent.com/j-pushkaraj/j-pushkaraj/main/assets/divider.svg?v=3" width="100%" alt="" />
</div>

<a id="overview"></a>
## ✍️ Executive Overview

**Blogzz** is a full-stack multi-user social blogging application built with **Flask**, **Flask-SQLAlchemy**, **Flask-Login**, and **Flask-WTF**. Writers can register with custom selectable profile avatars, publish and manage articles with strict author ownership protection, browse paginated community and per-author feeds, and navigate a responsive **Bootstrap 5 + Font Awesome 6** interface backed by SQLite.

<div align="center">
  <img src="https://raw.githubusercontent.com/j-pushkaraj/j-pushkaraj/main/assets/divider.svg?v=3" width="100%" alt="" />
</div>

<a id="features"></a>
## ✨ Key Features

| Module | Capability | Implementation Highlights |
| :--- | :--- | :--- |
| 🔐 **Secure User Auth** | Registration, login & sessions | Password hashing with `werkzeug.security`, persistent sessions via `Flask-Login`, and redirect-back (`next`) handling. |
| 🎨 **Avatar Selection** | Personalized writer profiles | 5 bundled avatar choices (`avatar1.jpg`–`avatar5.jpg`) with `default.png` fallback rendered across navbar, cards, and profile views. |
| 📝 **Full Post CRUD** | Create, read, update & delete | Authenticated publishing (`/post/new`), rich post view (`/post/<id>`), inline editing, and POST-only deletion. |
| 🛡️ **Ownership Guards** | Author-only mutations | Verifies `post.author == current_user` before edits or deletes; immediately aborts unauthorized requests with HTTP `403`. |
| 📖 **Paginated Feeds** | Scalable browsing experience | Reverse-chronological pagination (5 posts per page) across the main feed (`/home`) and author archives (`/user/<username>`). |
| ✅ **CSRF & Form Validation** | Hardened WTForms layer | `Flask-WTF` CSRF tokens plus `DataRequired`, `Length`, `Email`, `EqualTo`, and custom DB uniqueness checks for username/email. |
| 🚦 **Error Handling & Logging** | Production-minded telemetry | Custom `403`, `404`, and `500` error handlers paired with error-level file logging (`app.log`). |

<div align="center">
  <img src="https://raw.githubusercontent.com/j-pushkaraj/j-pushkaraj/main/assets/divider.svg?v=3" width="100%" alt="" />
</div>

<a id="architecture"></a>
## 🏗️ Application Architecture

```mermaid
flowchart LR
    Browser["User Browser (Bootstrap 5 + Font Awesome 6)"] -->|HTTP / CSRF Forms| App["Flask App (app.py)"]

    subgraph Security["Auth & Validation Layer"]
        LoginMgr["Flask-Login Session Manager"]
        WTF["Flask-WTF / WTForms Validators"]
        Hash["Werkzeug Password Hashing"]
    end

    subgraph Controllers["Core View Handlers"]
        Feed["Paginated Feeds (/home, /user)"]
        Auth["Auth Routes (/register, /login, /logout)"]
        CRUD["Post CRUD (/post/new, update, delete)"]
        Profile["Profile View (/profile)"]
    end

    subgraph Data["SQLAlchemy ORM + Pooling"]
        UserTbl[("User Table - 1:N")]
        PostTbl[("Post Table")]
        SQLite[("SQLite - instance/blog.db")]
    end

    App --> LoginMgr
    App --> WTF
    App --> Feed
    App --> Auth
    App --> CRUD
    App --> Profile

    Auth --> Hash
    Auth --> UserTbl
    Feed --> PostTbl
    CRUD -->|Author Ownership Check| PostTbl
    Profile --> UserTbl
    UserTbl --> SQLite
    PostTbl --> SQLite

    style Browser fill:#701a75,stroke:#fb7185,stroke-width:2px,color:#ffffff
    style App fill:#a21caf,stroke:#f5d0fe,stroke-width:2px,color:#ffffff
    style LoginMgr fill:#86198f,stroke:#f0abfc,stroke-width:1.5px,color:#ffffff
    style WTF fill:#86198f,stroke:#f0abfc,stroke-width:1.5px,color:#ffffff
    style Hash fill:#86198f,stroke:#f0abfc,stroke-width:1.5px,color:#ffffff
    style Feed fill:#be185d,stroke:#fda4af,stroke-width:1.5px,color:#ffffff
    style Auth fill:#be185d,stroke:#fda4af,stroke-width:1.5px,color:#ffffff
    style CRUD fill:#be185d,stroke:#fda4af,stroke-width:1.5px,color:#ffffff
    style Profile fill:#be185d,stroke:#fda4af,stroke-width:1.5px,color:#ffffff
    style UserTbl fill:#1e293b,stroke:#fb7185,stroke-width:2px,color:#f8fafc
    style PostTbl fill:#1e293b,stroke:#fb7185,stroke-width:2px,color:#f8fafc
    style SQLite fill:#0f172a,stroke:#c026d3,stroke-width:2px,color:#f8fafc
```

<div align="center">
  <img src="https://raw.githubusercontent.com/j-pushkaraj/j-pushkaraj/main/assets/divider.svg?v=3" width="100%" alt="" />
</div>

<a id="tech-stack"></a>
## 🛠️ Tech Stack

| Layer | Technology | Purpose |
| :--- | :--- | :--- |
| **Backend Framework** | ![Flask](https://img.shields.io/badge/Flask-000000?style=flat-square&logo=flask&logoColor=white) | Core routing, Jinja2 template rendering, flash messaging, and error handlers |
| **Authentication** | ![Flask-Login](https://img.shields.io/badge/Flask--Login_&_Werkzeug-C026D3?style=flat-square&logo=python&logoColor=white) | User session lifecycle (`UserMixin`, `@login_required`) and salted password hashes |
| **Forms & Validation** | ![WTForms](https://img.shields.io/badge/Flask--WTF_&_WTForms-9333EA?style=flat-square&logo=python&logoColor=white) | CSRF protection and server-side validation (`RegistrationForm`, `LoginForm`, `PostForm`) |
| **Database & ORM** | ![SQLite](https://img.shields.io/badge/SQLite_&_Flask--SQLAlchemy-003B57?style=flat-square&logo=sqlite&logoColor=white) | Relational `User` / `Post` persistence with engine pool configuration (`pool_size=10`) |
| **Frontend UI** | ![Bootstrap](https://img.shields.io/badge/Bootstrap_5.1_&_Font_Awesome_6-7952B3?style=flat-square&logo=bootstrap&logoColor=white) | Responsive card grid, dropdown navigation, pagination bar, and alert banners |

<div align="center">
  <img src="https://raw.githubusercontent.com/j-pushkaraj/j-pushkaraj/main/assets/divider.svg?v=3" width="100%" alt="" />
</div>

<a id="getting-started"></a>
## 🚀 Getting Started

### 1. Clone the Repository
```bash
git clone https://github.com/j-pushkaraj/Blogzz.git
cd Blogzz
```

### 2. Create Virtual Environment & Install Dependencies
```bash
python3 -m venv venv
source venv/bin/activate        # On Windows: venv\Scripts\activate

pip install flask flask-sqlalchemy flask-login flask-wtf wtforms email-validator werkzeug
```

### 3. Configure Secret Key
Before deploying or sharing publicly, update `app.config['SECRET_KEY']` in [`app.py`](app.py) to a strong random value.

### 4. Launch the Development Server
```bash
python app.py
```

The app automatically initializes `instance/blog.db` via `db.create_all()` on startup. Open your browser to:

- **Home Feed:** [`http://127.0.0.1:5000/home`](http://127.0.0.1:5000/home)
- **Register:** [`http://127.0.0.1:5000/register`](http://127.0.0.1:5000/register)
- **Login:** [`http://127.0.0.1:5000/login`](http://127.0.0.1:5000/login)

<div align="center">
  <img src="https://raw.githubusercontent.com/j-pushkaraj/j-pushkaraj/main/assets/divider.svg?v=3" width="100%" alt="" />
</div>

<a id="routes--models"></a>
## 📡 Routes & Data Models

### Application Endpoints

| Route | Methods | Access | Description |
| :--- | :---: | :---: | :--- |
| `/home` | `GET` | Public | Paginated global feed of recent blog posts (`?page=N`, 5 per page) |
| `/register` | `GET`, `POST` | Guest | New user signup with email/username validation and avatar picker |
| `/login` | `GET`, `POST` | Guest | Email + password sign-in via `Flask-Login` |
| `/logout` | `GET` | Authenticated | Ends user session and redirects to `/home` |
| `/post/new` | `GET`, `POST` | Authenticated | Publish a new blog post |
| `/post/<int:post_id>` | `GET` | Public | Full article detail page |
| `/post/<int:post_id>/update` | `GET`, `POST` | Author Only | Edit existing post (`403` for non-authors) |
| `/post/<int:post_id>/delete` | `POST` | Author Only | Permanently delete post (`403` for non-authors) |
| `/user/<username>` | `GET` | Public | Paginated archive of all posts by a specific author |
| `/profile` | `GET` | Authenticated | Signed-in user's profile view |

<details>
<summary><b>🗄️ Relational Schema (<code>app.py</code>)</b></summary>

- **`User`** (`UserMixin`, `db.Model`):
  - `id` (`Integer`, PK)
  - `username` (`String(20)`, unique, required)
  - `email` (`String(120)`, unique, required)
  - `image_file` (`String(20)`, defaults to `default.png`)
  - `password` (`String(60)`, Werkzeug hash)
  - `posts` (`relationship('Post', backref='author', lazy=True)`)
- **`Post`** (`db.Model`):
  - `id` (`Integer`, PK)
  - `title` (`String(100)`, required)
  - `content` (`Text`, required)
  - `date_posted` (`DateTime`, default `datetime.utcnow`)
  - `user_id` (`Integer`, FK → `user.id`, required)

</details>

<div align="center">
  <img src="https://raw.githubusercontent.com/j-pushkaraj/j-pushkaraj/main/assets/divider.svg?v=3" width="100%" alt="" />
</div>

<a id="project-structure"></a>
## 📁 Project Structure

```text
Blogzz/
├── app.py                          # Main Flask app, ORM models, WTForms, routes & error handlers
├── instance/
│   └── blog.db                     # SQLite database (auto-initialized on startup)
├── static/
│   ├── style.css                   # Custom typography, hero banner & footer styles
│   └── avatars/                    # Selectable profile avatars
│       ├── avatar1.jpg
│       ├── avatar2.jpg
│       ├── avatar3.jpg
│       ├── avatar4.jpg
│       ├── avatar5.jpg
│       └── default.png
└── templates/                      # Jinja2 Bootstrap 5 templates
    ├── base.html                   # Shared navbar, hero section, flash alerts & footer
    ├── home.html                   # Paginated community feed
    ├── register.html               # Signup form + visual avatar selector
    ├── login.html                  # User sign-in form
    ├── create_post.html            # Post creation & update form
    ├── edit_post.html              # Post editing template
    ├── post.html                   # Full article reader view
    ├── profile.html                # User profile & personal posts dashboard
    ├── user_posts.html             # Author-filtered paginated feed
    └── search.html                 # Search view template
```

<div align="center">
  <img src="https://raw.githubusercontent.com/j-pushkaraj/j-pushkaraj/main/assets/divider.svg?v=3" width="100%" alt="" />
</div>

<div align="center">

### 👨‍💻 Author

Built with ❤️ by **[Pushkaraj Joshi](https://github.com/j-pushkaraj)**

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:701a75,50:c026d3,100:fb7185&height=110&section=footer" width="100%" alt="Blogzz Footer" />

</div>
