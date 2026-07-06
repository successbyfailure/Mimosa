<script lang="ts">
  import { onMount } from 'svelte';
  import { goto } from '$app/navigation';
  import { authStore } from '$lib/stores/auth';

  type User = {
    username: string;
    role: string;
    created_at: string;
  };

  let users: User[] = [];
  let loading = false;
  let error: string | null = null;

  // Form: nuevo usuario
  let newUsername = '';
  let newPassword = '';
  let newRole = 'viewer';
  let formMessage: string | null = null;
  let formError: string | null = null;
  let formLoading = false;

  // Modal: editar usuario
  let editTarget: User | null = null;
  let editPassword = '';
  let editRole = 'viewer';
  let editMessage: string | null = null;
  let editError: string | null = null;
  let editLoading = false;

  const requestJson = async <T>(path: string, options?: RequestInit): Promise<T> => {
    const response = await fetch(path, {
      headers: { 'Content-Type': 'application/json', ...(options?.headers || {}) },
      credentials: 'include',
      ...options
    });
    if (!response.ok) {
      const payload = await response.json().catch(() => ({}));
      throw new Error(payload?.detail || 'Error en la solicitud');
    }
    if (response.status === 204) return {} as T;
    return response.json() as Promise<T>;
  };

  const loadUsers = async () => {
    loading = true;
    error = null;
    try {
      users = await requestJson<User[]>('/api/users');
    } catch (err) {
      error = err instanceof Error ? err.message : 'Error inesperado';
    } finally {
      loading = false;
    }
  };

  const createUser = async () => {
    formMessage = null;
    formError = null;
    if (!newUsername.trim() || !newPassword.trim()) {
      formError = 'Usuario y contraseña son obligatorios';
      return;
    }
    formLoading = true;
    try {
      await requestJson('/api/users', {
        method: 'POST',
        body: JSON.stringify({ username: newUsername.trim(), password: newPassword.trim(), role: newRole })
      });
      formMessage = `Usuario "${newUsername.trim()}" creado`;
      newUsername = '';
      newPassword = '';
      newRole = 'viewer';
      await loadUsers();
    } catch (err) {
      formError = err instanceof Error ? err.message : 'No se pudo crear el usuario';
    } finally {
      formLoading = false;
    }
  };

  const openEdit = (user: User) => {
    editTarget = user;
    editPassword = '';
    editRole = user.role;
    editMessage = null;
    editError = null;
  };

  const saveEdit = async () => {
    if (!editTarget) return;
    editMessage = null;
    editError = null;
    editLoading = true;
    try {
      const payload: Record<string, string> = { role: editRole };
      if (editPassword.trim()) payload.password = editPassword.trim();
      await requestJson(`/api/users/${encodeURIComponent(editTarget.username)}`, {
        method: 'PUT',
        body: JSON.stringify(payload)
      });
      editMessage = 'Usuario actualizado';
      editPassword = '';
      await loadUsers();
    } catch (err) {
      editError = err instanceof Error ? err.message : 'No se pudo actualizar';
    } finally {
      editLoading = false;
    }
  };

  const deleteUser = async (user: User) => {
    if (!confirm(`Eliminar usuario "${user.username}"?`)) return;
    try {
      await requestJson(`/api/users/${encodeURIComponent(user.username)}`, { method: 'DELETE' });
      if (editTarget?.username === user.username) editTarget = null;
      await loadUsers();
    } catch (err) {
      error = err instanceof Error ? err.message : 'No se pudo eliminar';
    }
  };

  const formatDate = (value: string) => {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
  };

  $: if (!$authStore.loading && $authStore.user && $authStore.user.role !== 'admin') {
    goto('/');
  }
  $: if (!$authStore.loading && !$authStore.user) {
    goto('/login');
  }

  onMount(() => {
    loadUsers();
  });
</script>

<section class="page-header">
  <div class="badge">Usuarios</div>
  <h1>Gestión de usuarios</h1>
  <p>Administra los usuarios con acceso al panel de control.</p>
</section>

{#if error}
  <div class="surface" style="padding: 16px; border-color: rgba(248, 113, 113, 0.5);">
    <strong>Error</strong>
    <div style="color: var(--muted); margin-top: 4px;">{error}</div>
  </div>
{/if}

<div class="section">
  <!-- Lista de usuarios -->
  <div class="surface" style="padding: 18px;">
    <div style="display: flex; justify-content: space-between; align-items: center;">
      <div>
        <div class="badge">Usuarios</div>
        <h3 style="margin-top: 12px;">Usuarios activos</h3>
      </div>
      <button class="ghost" on:click={loadUsers}>Recargar</button>
    </div>

    <div style="margin-top: 16px; overflow-x: auto;">
      <table class="table table-responsive">
        <thead>
          <tr>
            <th>Usuario</th>
            <th>Rol</th>
            <th>Creado</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          {#if loading}
            <tr><td colspan="4">Cargando...</td></tr>
          {:else if users.length === 0}
            <tr><td colspan="4">Sin usuarios.</td></tr>
          {:else}
            {#each users as user}
              <tr class={editTarget?.username === user.username ? 'row-selected' : ''}>
                <td data-label="Usuario">
                  <strong>{user.username}</strong>
                  {#if user.username === $authStore.user?.username}
                    <span style="font-size: 11px; color: var(--muted); margin-left: 6px;">(tú)</span>
                  {/if}
                </td>
                <td data-label="Rol">
                  <span class="badge" style={user.role === 'admin' ? 'border-color: rgba(99,102,241,0.5);' : ''}>
                    {user.role}
                  </span>
                </td>
                <td data-label="Creado">{formatDate(user.created_at)}</td>
                <td data-label="Acciones" style="display: flex; gap: 8px; flex-wrap: wrap;">
                  <button class="ghost" on:click={() => openEdit(user)}>Editar</button>
                  <button class="ghost" style="border-color: rgba(248,113,113,0.4); color: var(--danger);"
                    on:click={() => deleteUser(user)}>Eliminar</button>
                </td>
              </tr>
            {/each}
          {/if}
        </tbody>
      </table>
    </div>
  </div>

  <!-- Panel edición inline -->
  {#if editTarget}
    <div class="surface" style="padding: 18px;">
      <div class="badge">Editar</div>
      <h3 style="margin-top: 12px;">Editando: {editTarget.username}</h3>
      <div style="display: grid; gap: 12px; margin-top: 12px; max-width: 420px;">
        <label>
          <div style="font-size: 12px; color: var(--muted); margin-bottom: 4px;">Nueva contraseña</div>
          <input type="password" bind:value={editPassword} placeholder="Dejar vacío para no cambiar" />
        </label>
        <label>
          <div style="font-size: 12px; color: var(--muted); margin-bottom: 4px;">Rol</div>
          <select bind:value={editRole}>
            <option value="admin">admin</option>
            <option value="viewer">viewer</option>
          </select>
        </label>
      </div>
      {#if editMessage}
        <div style="margin-top: 10px; color: var(--success); font-size: 13px;">{editMessage}</div>
      {/if}
      {#if editError}
        <div style="margin-top: 10px; color: var(--danger); font-size: 13px;">{editError}</div>
      {/if}
      <div style="margin-top: 16px; display: flex; gap: 8px;">
        <button class="primary" disabled={editLoading} on:click={saveEdit}>
          {editLoading ? 'Guardando...' : 'Guardar cambios'}
        </button>
        <button class="ghost" on:click={() => editTarget = null}>Cancelar</button>
      </div>
    </div>
  {/if}

  <!-- Crear nuevo usuario -->
  <div class="surface" style="padding: 18px;">
    <div class="badge">Nuevo usuario</div>
    <h3 style="margin-top: 12px;">Crear usuario</h3>
    <div style="display: grid; gap: 12px; margin-top: 12px; max-width: 420px;">
      <label>
        <div style="font-size: 12px; color: var(--muted); margin-bottom: 4px;">Usuario</div>
        <input bind:value={newUsername} placeholder="nombre de usuario" />
      </label>
      <label>
        <div style="font-size: 12px; color: var(--muted); margin-bottom: 4px;">Contraseña</div>
        <input type="password" bind:value={newPassword} placeholder="contraseña segura" />
      </label>
      <label>
        <div style="font-size: 12px; color: var(--muted); margin-bottom: 4px;">Rol</div>
        <select bind:value={newRole}>
          <option value="admin">admin</option>
          <option value="viewer">viewer</option>
        </select>
      </label>
    </div>
    {#if formMessage}
      <div style="margin-top: 10px; color: var(--success); font-size: 13px;">{formMessage}</div>
    {/if}
    {#if formError}
      <div style="margin-top: 10px; color: var(--danger); font-size: 13px;">{formError}</div>
    {/if}
    <div style="margin-top: 16px;">
      <button class="primary" disabled={formLoading} on:click={createUser}>
        {formLoading ? 'Creando...' : 'Crear usuario'}
      </button>
    </div>
  </div>
</div>

<style>
  .row-selected {
    background: rgba(99, 102, 241, 0.08);
  }
</style>
