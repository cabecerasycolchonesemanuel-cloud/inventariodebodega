# Inventario de bodega

## Iniciar en esta computadora

Necesitas Node.js 20 o posterior. Desde la carpeta del proyecto ejecuta:

```powershell
npm install
npm start
```

Abre <http://127.0.0.1:3000>. No abras `index.html` directamente: el navegador necesita conectarse al servidor local.

La primera vez crea un usuario y una contraseña de al menos 10 caracteres. El backend escucha solo en `127.0.0.1`, por lo que no es accesible desde otros dispositivos. Los datos se guardan en `data/inventario.sqlite`; esa carpeta se excluye de Git. Conserva una copia de seguridad de esa base de datos.

### Conservar los datos del navegador anterior

Antes de iniciar el servidor, abre el `index.html` que usabas anteriormente y pulsa **Descargar respaldo local**. Luego inicia el servidor, abre la dirección local y selecciona el respaldo en la pantalla de inicio de sesión/configuración. Si la base de datos del servidor ya tiene inventario, el respaldo no lo sobrescribe.

Para ejecutar las pruebas:

```powershell
npm test
```
