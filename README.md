# web-technologies-2

## Backend

### Overview

The backend is a REST API built with **Node.js** and **TypeScript**. It serves as the server-side of a **recipe-sharing application**, allowing users to register, log in, and manage their own recipes. The server runs on `http://localhost:3000` and connects to a **MongoDB** database.

---

### Packages Used

| Package | Purpose |
|---|---|
| `express` | HTTP server and routing framework |
| `mongoose` / `mongodb` | MongoDB driver and ODM for database access |
| `bcrypt` | Password hashing and comparison |
| `jsonwebtoken` | JWT generation and verification for authentication |
| `dotenv` | Loading environment variables from a `.env` file |
| `cors` | Enabling Cross-Origin Resource Sharing |
| `typescript` | Typed superset of JavaScript |
| `ts-node` | Running TypeScript directly without pre-compiling |
| `nodemon` | Auto-restarting the server during development |

---

### Data Models

**User**
- `username` — unique display name
- `email` — unique email address
- `password` — bcrypt-hashed password

**Recipe**
- `title` — recipe name
- `description` — short summary
- `ingredients` — array of ingredient strings
- `instructions` — step-by-step preparation text
- `ownerId` — reference to the user who created the recipe
- `ownerUsername` — denormalized owner username

---

### API Endpoints

#### Authentication

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST` | `/api/register` | Public | Create a new user account |
| `POST` | `/api/login` | Public | Authenticate and receive a JWT token |
| `GET` | `/api/token-test` | 🔒 Required | Verify that a JWT token is valid |
| `DELETE` | `/api/account` | 🔒 Required | Delete the authenticated user's account and all their recipes |

#### Recipes

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/api/recipes` | Public | Retrieve all recipes |
| `GET` | `/api/recipes/:id` | Public | Retrieve a single recipe by ID |
| `POST` | `/api/recipes` | 🔒 Required | Create a new recipe (linked to the logged-in user) |
| `PATCH` | `/api/recipes/:id` | 🔒 Required | Update fields on an existing recipe (owner only) |
| `DELETE` | `/api/recipes/:id` | 🔒 Required | Delete a recipe (owner only) |

---

### Authentication

Protected routes use **JWT Bearer token** authentication. After a successful login, the client receives a token that must be included in the `Authorization` header as `Bearer <token>`. Tokens expire after **1 hour**.

---

## Frontend

### Overview

The frontend is a single-page application built with **Angular 21** and **TypeScript**. It provides a UI for the recipe-sharing app, communicating with the backend API via Angular's `HttpClient`. The application is structured as a single standalone component with multiple in-page views (home, login, register, create, edit) rendered conditionally using Angular's `@if` and `@for` control flow.

---

### Packages Used

| Package | Purpose |
|---|---|
| `@angular/core` | Core Angular framework (components, signals, DI) |
| `@angular/common` | Common directives and `HttpClient` |
| `@angular/forms` | Two-way data binding via `FormsModule` and `ngModel` |
| `@angular/router` | Client-side routing (configured but available) |
| `@angular/platform-browser` | Browser bootstrapping |
| `rxjs` | Reactive streams for HTTP responses |
| `@angular/cli` / `@angular/build` | Dev tooling, serving, and building the app |
| `typescript` | Typed superset of JavaScript |
| `vitest` | Unit testing framework |
| `prettier` | Code formatting |

---

### Application Structure

The app is built as a single **standalone component** (`App`) with no additional routing pages. Views are toggled via a `view` signal, and state is managed entirely using Angular **signals** and **computed values**.

**Signals used for state:**
- `recipes` — list of all recipes loaded from the API
- `token` — the current JWT token (persisted to `localStorage`)
- `currentUser` — the authenticated user object (persisted to `localStorage`)
- `view` — the active view (`home` | `login` | `register` | `create` | `edit`)
- `errorMessage` / `successMessage` — flash messages
- `editingRecipe` — the recipe currently being edited
- `isLoggedIn` — computed from `token`, drives the navbar UI

---

### Views & Features

| View | Description |
|---|---|
| `home` | Displays all recipes in a card grid. Owners see edit/delete buttons on their own cards. |
| `login` | Modal form — authenticates the user and stores the JWT in `localStorage`. |
| `register` | Modal form — creates a new account and redirects to login. |
| `create` | Modal form — submits a new recipe to the API (requires login). |
| `edit` | Modal form — pre-filled with an existing recipe's data; saves changes via `PATCH`. |

---

### Authentication Flow

1. On app load, the JWT and user are restored from `localStorage` if present.
2. Logging in stores the token and user in both signals and `localStorage`.
3. Protected API requests (create, edit, delete) attach the token as a `Bearer` header.
4. Logging out clears all state and `localStorage` entries.
