# API Test Commands (curl)

Set a variable for the JWT token after login to reuse it easily:

```bash
TOKEN="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI2OWQyNDBlZTY4OGQ1NWQ2MDlhNmQwMDgiLCJ1c2VybmFtZSI6ImJpdHdpemFyZCIsImVtYWlsIjoib3Jvc3pwQHByb3Rvbi5tZSIsImlhdCI6MTc3NTM4NjkzMiwiZXhwIjoxNzc1MzkwNTMyLCJqdGkiOiJjNDk3YjliNi1jZTYzLTRhYTMtOGYwMS00ZDU0ODNiMDNlYWQifQ.EcA5uIlkxqgYJkxAc10piVV2kIN4-HopRlAIVYv-jLY"
```

---

## Register User

```bash
curl -X POST http://localhost:3000/api/register \
  -H "Content-Type: application/json" \
  -d '{"username": "testuser", "email": "test@example.com", "password": "testpassword"}'
```

---

## Login User

```bash
curl -X POST http://localhost:3000/api/login \
  -H "Content-Type: application/json" \
  -d '{"username": "testuser", "password": "testpassword"}'
```

> Copy the returned token and set it: `TOKEN="<returned_token>"`

---

## Create Recipe

```bash
curl -X POST http://localhost:3000/api/recipes \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" \
  -d '{
    "title": "Test Recipe",
    "description": "The description of a test recipe",
    "ingredients": ["test ingredient 1", "test ingredient 2"],
    "instructions": "Test instructions for the recipe"
  }'
```

---

## Get All Recipes

```bash
curl -X GET http://localhost:3000/api/recipes
```

---

## Get Single Recipe

```bash
curl -X GET http://localhost:3000/api/recipes/<RECIPE_ID>
```

---

## Patch Recipe

```bash
curl -X PATCH http://localhost:3000/api/recipes/<RECIPE_ID> \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"description": "The description of a test recipe updated again"}'
```

---

## Delete Recipe

```bash
curl -X DELETE http://localhost:3000/api/recipes/<RECIPE_ID> \
  -H "Authorization: Bearer $TOKEN"
```

---

## Delete Account

```bash
curl -X DELETE http://localhost:3000/api/account \
  -H "Authorization: Bearer $TOKEN"
```
