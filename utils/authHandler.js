let userController = require('../controllers/users')
let jwt = require('jsonwebtoken')
let fs = require('fs')
let path = require('path')

let PUBLIC_KEY_CACHE = null;
function getPublicKey() {
    if (PUBLIC_KEY_CACHE) return PUBLIC_KEY_CACHE;
    let keyPath = path.join(__dirname, '..', 'keys', 'public.pem');
    PUBLIC_KEY_CACHE = fs.readFileSync(keyPath);
    return PUBLIC_KEY_CACHE;
}
module.exports = {
    CheckLogin: async function (req, res, next) {
        try {
            let token = req.headers.authorization;
            if (!token || !token.startsWith("Bearer")) {
                res.status(403).send({ message: "ban chua dang nhap" })
                return;
            }
            token = token.split(' ')[1]
            let result = jwt.verify(token, getPublicKey(), { algorithms: ['RS256'] });
            if (result.exp * 1000 < Date.now()) {
                res.status(403).send({ message: "ban chua dang nhap" })
                return;
            }
            let getUser = await userController.GetUserById(result.id);
            let user = Array.isArray(getUser) ? getUser[0] : getUser;
            if (!user) {
                res.status(403).send({ message: "ban chua dang nhap" })
            } else {
                req.user = user;
                next();
            }
        } catch (error) {
            res.status(403).send({ message: "ban chua dang nhap" })
        }

    }
}
