import { Component, OnInit, signal, computed, inject } from '@angular/core';
import { HttpClient, HttpHeaders } from '@angular/common/http';
import { FormsModule } from '@angular/forms';
import { CommonModule } from '@angular/common';

interface Recipe {
  _id: string;
  title: string;
  description: string;
  ingredients: string[];
  instructions: string;
  ownerId: string;
  ownerUsername?: string;
}

interface User {
  _id: string;
  username: string;
  email: string;
}

@Component({
  selector: 'app-root',
  imports: [FormsModule, CommonModule],
  templateUrl: './app.html',
  styleUrl: './app.css'
})
export class App implements OnInit {
  private http = inject(HttpClient);
  private apiUrl = 'http://localhost:3000/api';

  recipes = signal<Recipe[]>([]);
  currentUser = signal<User | null>(null);
  token = signal<string | null>(null);
  view = signal<'home' | 'login' | 'register' | 'create' | 'edit'>('home');
  errorMessage = signal('');
  successMessage = signal('');

  loginForm = { identifier: '', password: '' };
  registerForm = { username: '', email: '', password: '' };
  createForm = { title: '', description: '', ingredientsRaw: '', instructions: '' };
  editForm = { title: '', description: '', ingredientsRaw: '', instructions: '' };
  editingRecipe = signal<Recipe | null>(null);

  isLoggedIn = computed(() => this.token() !== null);

  ngOnInit() {
    const storedToken = localStorage.getItem('token');
    const storedUser = localStorage.getItem('user');
    if (storedToken && storedUser) {
      this.token.set(storedToken);
      this.currentUser.set(JSON.parse(storedUser));
    }
    this.loadRecipes();
  }

  loadRecipes() {
    this.http.get<Recipe[]>(`${this.apiUrl}/recipes`).subscribe({
      next: (data) => this.recipes.set(data),
      error: () => this.showError('Failed to load recipes'),
    });
  }

  login() {
    this.clearMessages();
    this.http.post<{ user: User; token: string }>(`${this.apiUrl}/login`, {
      username: this.loginForm.identifier,
      password: this.loginForm.password,
    }).subscribe({
      next: (res) => {
        this.token.set(res.token);
        this.currentUser.set(res.user);
        localStorage.setItem('token', res.token);
        localStorage.setItem('user', JSON.stringify(res.user));
        this.loginForm = { identifier: '', password: '' };
        this.view.set('home');
        this.showSuccess(`Welcome back, ${res.user.username}!`);
      },
      error: (err) => this.showError(err.error?.message ?? 'Login failed'),
    });
  }

  register() {
    this.clearMessages();
    this.http.post<User>(`${this.apiUrl}/register`, this.registerForm).subscribe({
      next: () => {
        this.loginForm.identifier = this.registerForm.username;
        this.registerForm = { username: '', email: '', password: '' };
        this.view.set('login');
        this.showSuccess('Account created! Please log in.');
      },
      error: (err) => this.showError(err.error?.message ?? 'Registration failed'),
    });
  }

  logout() {
    this.token.set(null);
    this.currentUser.set(null);
    localStorage.removeItem('token');
    localStorage.removeItem('user');
    this.view.set('home');
  }

  createRecipe() {
    this.clearMessages();
    const ingredients = this.createForm.ingredientsRaw
      .split('\n')
      .map((i) => i.trim())
      .filter((i) => i.length > 0);

    this.http.post<Recipe>(`${this.apiUrl}/recipes`, {
      title: this.createForm.title,
      description: this.createForm.description,
      ingredients,
      instructions: this.createForm.instructions,
    }, {
      headers: new HttpHeaders({ Authorization: `Bearer ${this.token()}` }),
    }).subscribe({
      next: (recipe) => {
        this.recipes.update((list) => [recipe, ...list]);
        this.createForm = { title: '', description: '', ingredientsRaw: '', instructions: '' };
        this.view.set('home');
        this.showSuccess('Recipe published!');
      },
      error: (err) => this.showError(err.error?.message ?? 'Failed to create recipe'),
    });
  }

  deleteRecipe(id: string) {
    this.http.delete(`${this.apiUrl}/recipes/${id}`, {
      headers: new HttpHeaders({ Authorization: `Bearer ${this.token()}` }),
    }).subscribe({
      next: () => {
        this.recipes.update((list) => list.filter((r) => r._id !== id));
        this.showSuccess('Recipe deleted.');
      },
      error: (err) => this.showError(err.error?.message ?? 'Failed to delete recipe'),
    });
  }

  openEdit(recipe: Recipe) {
    this.clearMessages();
    this.editingRecipe.set(recipe);
    this.editForm = {
      title: recipe.title,
      description: recipe.description,
      ingredientsRaw: recipe.ingredients.join('\n'),
      instructions: recipe.instructions,
    };
    this.view.set('edit');
  }

  saveEdit() {
    const recipe = this.editingRecipe();
    if (!recipe) return;
    this.clearMessages();

    const ingredients = this.editForm.ingredientsRaw
      .split('\n')
      .map((i) => i.trim())
      .filter((i) => i.length > 0);

    this.http.patch<Recipe>(`${this.apiUrl}/recipes/${recipe._id}`, {
      title: this.editForm.title,
      description: this.editForm.description,
      ingredients,
      instructions: this.editForm.instructions,
    }, {
      headers: new HttpHeaders({ Authorization: `Bearer ${this.token()}` }),
    }).subscribe({
      next: (updated) => {
        this.recipes.update((list) => list.map((r) => r._id === updated._id ? updated : r));
        this.editingRecipe.set(null);
        this.view.set('home');
        this.showSuccess('Recipe updated!');
      },
      error: (err) => this.showError(err.error?.message ?? 'Failed to update recipe'),
    });
  }

  isOwner(recipe: Recipe): boolean {
    return this.currentUser()?._id === recipe.ownerId;
  }

  openCreate() { this.clearMessages(); this.view.set('create'); }
  openLogin()  { this.clearMessages(); this.view.set('login'); }
  openRegister() { this.clearMessages(); this.view.set('register'); }
  closeModal() { this.editingRecipe.set(null); this.view.set('home'); this.clearMessages(); }

  private showError(msg: string) {
    this.errorMessage.set(msg);
    this.successMessage.set('');
  }

  private showSuccess(msg: string) {
    this.successMessage.set(msg);
    this.errorMessage.set('');
  }

  private clearMessages() {
    this.errorMessage.set('');
    this.successMessage.set('');
  }
}
