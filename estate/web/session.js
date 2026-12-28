// Create the key that signs login sessions.
const { generateKeyPairSync } = require("node:crypto");

const { publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
process.stdout.write(publicKey.export({ type: "spki", format: "pem" }));
