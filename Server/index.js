import express from 'express'
import logger from 'morgan'
import dotenv from 'dotenv'
import cookieParser from 'cookie-parser'
import jwt from 'jsonwebtoken'
import bcrypt from 'bcrypt'
import cookie from 'cookie';

import {createServer} from 'node:http'
import {Server} from 'socket.io'
import { createClient } from '@libsql/client'
import {  SALT_ROUND, SECRET_JWT_KEY, URL } from './config.js'

dotenv.config()

const PORT = process.env.PORT || 3000
const app = express()
const server = createServer(app)
const io = new Server(server, {
    connectionStateRecovery :{}
})


app.use(express.json())
app.use(cookieParser(process.env.SECRET_JWT_KEY))

const db = createClient({
    url: URL,
    authToken: process.env.DB_TOKEN
})

io.use((socket, next) => {
    const cookieHeader = socket.request.headers.cookie;

    if (cookieHeader) {
        const cookies = cookie.parse(cookieHeader);
        socket.request.cookies = cookies;
    } else {
        socket.request.cookies = {};
    }
    next();
});

io.on('connection', async (socket) => {
    socket.on('chat message', async (msg) => {
        const token = socket.request.cookies?.session_token;
        const data = jwt.verify(token, SECRET_JWT_KEY)
        const fechaHora = new Date();
        const ahora = new Date();
        
        let time = ahora.getDate() + '-' + ahora.getMonth() + '-' + ahora.getFullYear() + ' ' + ahora.getHours() + ':' + ahora.getMinutes()
        let result
        let username = data.user
        try{
            result = await db.execute({
                sql:' INSERT INTO messages (content, sender, time) VALUES (:message, :user, :time)',
                args: {  message: msg, user: username, time: time }
            })
        }catch (e){
            console.error(e)
            return
        }

        io.emit('chat message', msg, result.lastInsertRowid.toString(), data.user, time)
    })

    if (!socket.recovered) {
        try {
            const result = await db.execute({
                sql: 'SELECT * FROM messages WHERE id > ?',
                args: [socket.handshake.auth.serverOffset ?? 0]
            })

            result.rows.forEach( row => {
                socket.emit('chat message', row.content, row.id.toString(), row.sender, row.time)
            })
        } catch (e) {
            console.error(e)
            return
        }
    }
})

app.post('/api/login', async (req, res) => {
    const { user, pass } = req.body

    try {
        const result = await db.execute({
            sql: 'SELECT * FROM users WHERE lower(usuario) = lower(?)',
            args: [user]
        })

        if (result.rows.length === 0) {
            return res.status(401).json({ error: 'Usuario o contraseña incorrectos' })
        }

        const dbUser = result.rows[0]

        const match = await bcrypt.compare(pass, dbUser.password)

        if (match) {
            const token = jwt.sign({id: dbUser.id, user: dbUser.usuario}, SECRET_JWT_KEY)
            res.cookie('session_token', token, {
                httpOnly: true,
                secure: false,
                sameSite: 'strict',
            })

            return res.json({ success: true, redirectUrl: '/chat' })
        }
        return res.status(401).json({ success: false, error: 'Usuario o contraseña incorrectos' })

    } catch (e) {
        console.error(e)
        return res.status(500).json({ error: 'Error interno del servidor' })
    }
})

app.post('/api/register', async (req,res) => {
    const { user, pass } = req.body
    let result2
    const id = crypto.randomUUID()
    const hashPass = await bcrypt.hash(pass, SALT_ROUND)

    if(pass.length < 8){
        return res.json({ success: false, mensaje: 'La contraseña debe ser igual o mayor a 8 caracteres' })
    }

    try{
        const result = await db.execute({
            sql: 'SELECT * FROM users WHERE lower(usuario) = lower(?)',
            args: [user]
        })

        if (result.rows.length === 0) {
            result2 = await db.execute({
                sql:' INSERT INTO users (id, usuario, password) VALUES (:id, :user, :pass)',
                args: {  id:id, user: user, pass: hashPass }
            })
            return res.json({ success: true })
        } else {
            return res.json({ success: false, mensaje: 'Nombre de usuario ya en uso' })
        }
            
    }catch (e){
        console.error(e)
        return res.status(500).json({ error: 'Error interno del servidor' })
    } 
})


app.use((req, res, next) => {
  req.session = { user: null    }

  try {
    const data = jwt.verify(token, SECRET_JWT_KEY)
    req.session.user = data
  } catch {}

  next()
})


app.get('/', (req, res) => {
    const token = req.cookies.session_token
    if(!token){
        res.sendFile(process.cwd() + '/Client/index.html')
    }else{
        res.redirect('/chat')
    }
})

app.get('/chat', (req, res) => {
    const token = req.cookies.session_token
    if(!token){
        res.redirect('/')
    }else{
        res.sendFile(process.cwd() + '/Client/chat.html')
    }
})

app.post('/api/logout', (req, res) => {
    return res.clearCookie('session_token').json({ 
        success: true, 
        message: 'Logout successful',
        redirectUrl: '/' 
    })
})

server.listen(PORT, () => {
    console.log('Server en', PORT)
})

