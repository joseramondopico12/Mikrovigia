const dbName = 'mikrovigia';
const appUser = (process.env.MONGO_APP_USERNAME || 'mikrovigia_app').trim();
const appPassword = (process.env.MONGO_APP_PASSWORD || '').trim();

if (!appUser || !appPassword) {
  throw new Error('MONGO_APP_USERNAME and MONGO_APP_PASSWORD must be defined to initialize MongoDB.');
}

const targetDb = db.getSiblingDB(dbName);
const existing = targetDb.getUser(appUser);
if (!existing) {
  targetDb.createUser({
    user: appUser,
    pwd: appPassword,
    roles: [{ role: 'readWrite', db: dbName }],
  });
  print(`[MikroVigia] Created dedicated user "${appUser}" on database "${dbName}".`);
} else {
  print(`[MikroVigia] User "${appUser}" already exists on database "${dbName}".`);
}
