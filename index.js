import express from 'express'
import cors from 'cors'
import cookieParser from 'cookie-parser'
import bcrypt from 'bcrypt'
import { randomUUID } from 'crypto'
import db from './db.js'
import dotenv from 'dotenv'

dotenv.config()

const app = express()
const PORT = process.env.PORT || 8080

// ==========================================
// 1. БАЗОВЫЕ НАСТРОЙКИ
// ==========================================
app.set('trust proxy', 1) // Важно для работы secure-куки на Netrun

app.use(cors({
  origin: 'https://kostya28x.github.io', 
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
}))

app.use(express.json())
app.use(cookieParser())

// ==========================================
// 2. АУТЕНТИФИКАЦИЯ И ПОЛЬЗОВАТЕЛИ
// ==========================================

// Проверка работы сервера
app.get('/api/v1/health', (req, res) => {
  res.json({ status: 'ok', message: 'Сервер Версты работает!' })
})

// Регистрация
app.post('/api/v1/auth/register', async (req, res) => {
  try {
    const { email, password, name } = req.body
    const existingUser = db.prepare('SELECT * FROM users WHERE email = ?').get(email)
    if (existingUser) {
      return res.status(400).json({ error: 'Пользователь с таким email уже существует' })
    }

    const passwordHash = await bcrypt.hash(password, 10)
    const result = db.prepare('INSERT INTO users (email, password_hash, name) VALUES (?, ?, ?)').run(email, passwordHash, name)

    const sessionId = randomUUID()
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000)
    db.prepare('INSERT INTO sessions (id, user_id, expires_at) VALUES (?, ?, ?)').run(sessionId, result.lastInsertRowid, expiresAt.toISOString())

    res.cookie('sessionId', sessionId, {
      httpOnly: true,
      secure: true,
      sameSite: 'none',
      path: '/',
      maxAge: 7 * 24 * 60 * 60 * 1000
    })

    res.json({ message: 'Регистрация успешна', user: { id: result.lastInsertRowid, name, email } })
  } catch (error) {
    console.error(error)
    res.status(500).json({ error: 'Ошибка сервера при регистрации' })
  }
})

// Вход
app.post('/api/v1/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body
    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email)
    if (!user) return res.status(400).json({ error: 'Неверный email или пароль' })

    const isValid = await bcrypt.compare(password, user.password_hash)
    if (!isValid) return res.status(400).json({ error: 'Неверный email или пароль' })

    const sessionId = randomUUID()
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000)
    db.prepare('INSERT INTO sessions (id, user_id, expires_at) VALUES (?, ?, ?)').run(sessionId, user.id, expiresAt.toISOString())

    res.cookie('sessionId', sessionId, {
      httpOnly: true,
      secure: true,
      sameSite: 'none',
      path: '/',
      maxAge: 7 * 24 * 60 * 60 * 1000
    })

    res.json({ message: 'Вход выполнен', user: { id: user.id, name: user.name, email: user.email, role: user.role } })
  } catch (error) {
    console.error(error)
    res.status(500).json({ error: 'Ошибка сервера при входе' })
  }
})

// Кто я?
app.get('/api/v1/me', (req, res) => {
  const sessionId = req.cookies.sessionId
  if (!sessionId) return res.status(401).json({ error: 'Не авторизован' })

  const session = db.prepare('SELECT * FROM sessions WHERE id = ?').get(sessionId)
  if (!session || new Date(session.expires_at) < new Date()) {
    return res.status(401).json({ error: 'Сессия истекла' })
  }

  const user = db.prepare('SELECT id, name, email, role, avatar FROM users WHERE id = ?').get(session.user_id)
  res.json({ user })
})

// Выход
app.post('/api/v1/auth/logout', (req, res) => {
  const sessionId = req.cookies.sessionId
  if (sessionId) {
    db.prepare('DELETE FROM sessions WHERE id = ?').run(sessionId)
  }
  res.clearCookie('sessionId')
  res.json({ message: 'Выход выполнен' })
})

// Обновление аватарки
app.post('/api/v1/me/avatar', (req, res) => {
  const sessionId = req.cookies.sessionId
  if (!sessionId) return res.status(401).json({ error: 'Не авторизован' })
  const session = db.prepare('SELECT * FROM sessions WHERE id = ?').get(sessionId)
  if (!session || new Date(session.expires_at) < new Date()) return res.status(401).json({ error: 'Сессия истекла' })

  const { avatar } = req.body
  try {
    db.prepare('UPDATE users SET avatar = ? WHERE id = ?').run(avatar, session.user_id)
    res.json({ message: 'Аватарка обновлена' })
  } catch (error) {
    res.status(500).json({ error: 'Ошибка при сохранении' })
  }
})

// Обновление имени
app.patch('/api/v1/me/name', (req, res) => {
  const sessionId = req.cookies.sessionId
  if (!sessionId) return res.status(401).json({ error: 'Не авторизован' })
  const session = db.prepare('SELECT * FROM sessions WHERE id = ?').get(sessionId)
  if (!session || new Date(session.expires_at) < new Date()) return res.status(401).json({ error: 'Сессия истекла' })

  const { name } = req.body
  if (!name || name.trim().length < 2) return res.status(400).json({ error: 'Имя слишком короткое' })

  try {
    db.prepare('UPDATE users SET name = ? WHERE id = ?').run(name, session.user_id)
    res.json({ message: 'Имя обновлено', name })
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера' })
  }
})

// Обновление пароля
app.patch('/api/v1/me/password', async (req, res) => {
  const sessionId = req.cookies.sessionId
  if (!sessionId) return res.status(401).json({ error: 'Не авторизован' })
  const session = db.prepare('SELECT * FROM sessions WHERE id = ?').get(sessionId)
  if (!session || new Date(session.expires_at) < new Date()) return res.status(401).json({ error: 'Сессия истекла' })

  const { oldPassword, newPassword } = req.body
  if (!oldPassword || !newPassword) return res.status(400).json({ error: 'Заполните все поля' })
  if (newPassword.length < 6) return res.status(400).json({ error: 'Пароль должен быть не менее 6 символов' })

  try {
    const user = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(session.user_id)
    const isValid = await bcrypt.compare(oldPassword, user.password_hash)
    if (!isValid) return res.status(400).json({ error: 'Неверный старый пароль' })

    const newHash = await bcrypt.hash(newPassword, 10)
    db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(newHash, session.user_id)
    res.json({ message: 'Пароль обновлен' })
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера' })
  }
})

// ==========================================
// 3. ИЗБРАННОЕ И ОТЗЫВЫ
// ==========================================

// Получить избранное (свое)
app.get('/api/v1/me/favorites', (req, res) => {
  const sessionId = req.cookies.sessionId
  if (!sessionId) return res.status(401).json({ error: 'Не авторизован' })
  const session = db.prepare('SELECT * FROM sessions WHERE id = ?').get(sessionId)
  if (!session || new Date(session.expires_at) < new Date()) return res.status(401).json({ error: 'Сессия истекла' })

  const favorites = db.prepare('SELECT route_id FROM favorites WHERE user_id = ?').all(session.user_id)
  res.json({ favorites: favorites.map(f => f.route_id) })
})

// Добавить в избранное
app.post('/api/v1/me/favorites', (req, res) => {
  const sessionId = req.cookies.sessionId
  if (!sessionId) return res.status(401).json({ error: 'Не авторизован' })
  const session = db.prepare('SELECT * FROM sessions WHERE id = ?').get(sessionId)
  if (!session) return res.status(401).json({ error: 'Сессия истекла' })

  const { routeId } = req.body
  try {
    db.prepare('INSERT OR IGNORE INTO favorites (user_id, route_id) VALUES (?, ?)').run(session.user_id, routeId)
    res.json({ message: 'Добавлено в избранное' })
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера' })
  }
})

// Удалить из избранного
app.delete('/api/v1/me/favorites', (req, res) => {
  const sessionId = req.cookies.sessionId
  if (!sessionId) return res.status(401).json({ error: 'Не авторизован' })
  const session = db.prepare('SELECT * FROM sessions WHERE id = ?').get(sessionId)
  if (!session) return res.status(401).json({ error: 'Сессия истекла' })

  const { routeId } = req.body
  try {
    db.prepare('DELETE FROM favorites WHERE user_id = ? AND route_id = ?').run(session.user_id, routeId)
    res.json({ message: 'Удалено из избранного' })
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера' })
  }
})

// Получить избранное любого пользователя
app.get('/api/v1/users/:userId/favorites', (req, res) => {
  const { userId } = req.params
  try {
    const favorites = db.prepare('SELECT route_id FROM favorites WHERE user_id = ?').all(userId)
    res.json({ favorites: favorites.map(f => f.route_id) })
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера' })
  }
})

// Получить отзывы для маршрута
app.get('/api/v1/routes/:routeId/reviews', (req, res) => {
  const { routeId } = req.params
  const sessionId = req.cookies.sessionId
  let currentUserId = null

  if (sessionId) {
    const session = db.prepare('SELECT user_id FROM sessions WHERE id = ?').get(sessionId)
    if (session) currentUserId = session.user_id
  }

  try {
    const reviews = db.prepare(`
      SELECT r.*, u.name as user_name, u.avatar as user_avatar, u.role as user_role,
      (SELECT COUNT(*) FROM review_likes WHERE review_id = r.id) as likes_count
      FROM reviews r
      JOIN users u ON r.user_id = u.id
      WHERE r.route_id = ?
      ORDER BY r.created_at DESC
    `).all(routeId)

    const reviewsWithLikes = reviews.map(rev => {
      let isLiked = false
      if (currentUserId) {
        const like = db.prepare('SELECT * FROM review_likes WHERE review_id = ? AND user_id = ?').get(rev.id, currentUserId)
        isLiked = !!like
      }
      return { ...rev, isLiked }
    })

    const ratingData = db.prepare('SELECT AVG(rating) as avg_rating, COUNT(*) as count FROM reviews WHERE route_id = ?').get(routeId)
    const avgRating = ratingData.avg_rating ? Number(ratingData.avg_rating).toFixed(1) : 0
    const reviewCount = ratingData.count

    res.json({ reviews: reviewsWithLikes, avgRating, reviewCount })
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера' })
  }
})

// Добавить отзыв
app.post('/api/v1/routes/:routeId/reviews', (req, res) => {
  const { routeId } = req.params
  const sessionId = req.cookies.sessionId
  if (!sessionId) return res.status(401).json({ error: 'Войдите, чтобы оставить отзыв' })
  const session = db.prepare('SELECT * FROM sessions WHERE id = ?').get(sessionId)
  if (!session) return res.status(401).json({ error: 'Сессия истекла' })

  const { rating, text } = req.body
  if (!rating || !text) return res.status(400).json({ error: 'Заполните оценку и текст' })

  try {
    db.prepare('INSERT INTO reviews (route_id, user_id, rating, text) VALUES (?, ?, ?, ?)').run(routeId, session.user_id, rating, text)
    res.json({ message: 'Отзыв добавлен' })
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера' })
  }
})

// Лайкнуть отзыв
app.post('/api/v1/reviews/:reviewId/like', (req, res) => {
  const { reviewId } = req.params
  const sessionId = req.cookies.sessionId
  if (!sessionId) return res.status(401).json({ error: 'Войдите, чтобы лайкнуть' })
  const session = db.prepare('SELECT * FROM sessions WHERE id = ?').get(sessionId)
  if (!session) return res.status(401).json({ error: 'Сессия истекла' })

  try {
    const existingLike = db.prepare('SELECT * FROM review_likes WHERE review_id = ? AND user_id = ?').get(reviewId, session.user_id)
    if (existingLike) {
      db.prepare('DELETE FROM review_likes WHERE review_id = ? AND user_id = ?').run(reviewId, session.user_id)
      res.json({ message: 'Лайк убран', liked: false })
    } else {
      db.prepare('INSERT INTO review_likes (review_id, user_id) VALUES (?, ?)').run(reviewId, session.user_id)
      res.json({ message: 'Лайк поставлен', liked: true })
    }
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера' })
  }
})

// Получить все рейтинги
app.get('/api/v1/routes/ratings', (req, res) => {
  try {
    const ratings = db.prepare(`SELECT route_id, AVG(rating) as avg_rating, COUNT(*) as count FROM reviews GROUP BY route_id`).all()
    res.json({ ratings })
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера' })
  }
})

// Получить мои отзывы
app.get('/api/v1/me/reviews', (req, res) => {
  const sessionId = req.cookies.sessionId
  if (!sessionId) return res.status(401).json({ error: 'Не авторизован' })
  const session = db.prepare('SELECT * FROM sessions WHERE id = ?').get(sessionId)
  if (!session || new Date(session.expires_at) < new Date()) return res.status(401).json({ error: 'Сессия истекла' })

  try {
    const myReviews = db.prepare(`
      SELECT r.*, (SELECT COUNT(*) FROM review_likes WHERE review_id = r.id) as likes_count
      FROM reviews r
      WHERE r.user_id = ?
      ORDER BY r.created_at DESC
    `).all(session.user_id)
    res.json({ reviews: myReviews })
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера' })
  }
})

// Получить отзывы любого пользователя
app.get('/api/v1/users/:userId/reviews', (req, res) => {
  const { userId } = req.params
  try {
    const myReviews = db.prepare(`
      SELECT r.*, (SELECT COUNT(*) FROM review_likes WHERE review_id = r.id) as likes_count
      FROM reviews r
      WHERE r.user_id = ?
      ORDER BY r.created_at DESC
    `).all(userId)
    res.json({ reviews: myReviews })
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера' })
  }
})

// Удалить отзыв (только для админа)
app.delete('/api/v1/reviews/:reviewId', (req, res) => {
  const { reviewId } = req.params
  const sessionId = req.cookies.sessionId
  if (!sessionId) return res.status(401).json({ error: 'Не авторизован' })
  const session = db.prepare('SELECT * FROM sessions WHERE id = ?').get(sessionId)
  if (!session) return res.status(401).json({ error: 'Сессия истекла' })

  const user = db.prepare('SELECT role FROM users WHERE id = ?').get(session.user_id)
  if (user.role !== 'admin') return res.status(403).json({ error: 'У вас нет прав на удаление' })

  try {
    db.prepare('DELETE FROM reviews WHERE id = ?').run(reviewId)
    res.json({ message: 'Отзыв удален' })
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера' })
  }
})

// ==========================================
// 4. ФОРУМ
// ==========================================

// Получить все темы
app.get('/api/v1/forum/threads', (req, res) => {
  try {
    const threads = db.prepare(`
      SELECT t.*, u.id as user_id, u.name as user_name, u.avatar as user_avatar,
      (SELECT COUNT(*) FROM forum_posts WHERE thread_id = t.id) as posts_count
      FROM forum_threads t
      JOIN users u ON t.user_id = u.id
      ORDER BY t.created_at DESC
    `).all()
    res.json({ threads })
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера' })
  }
})

// Создать тему
app.post('/api/v1/forum/threads', (req, res) => {
  const sessionId = req.cookies.sessionId
  if (!sessionId) return res.status(401).json({ error: 'Войдите, чтобы создать тему' })
  const session = db.prepare('SELECT * FROM sessions WHERE id = ?').get(sessionId)
  if (!session) return res.status(401).json({ error: 'Сессия истекла' })

  const { title } = req.body
  if (!title || title.trim().length < 5) return res.status(400).json({ error: 'Заголовок слишком короткий' })

  try {
    const result = db.prepare('INSERT INTO forum_threads (title, user_id) VALUES (?, ?)').run(title, session.user_id)
    res.json({ message: 'Тема создана', id: result.lastInsertRowid })
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера' })
  }
})

// Получить сообщения темы
app.get('/api/v1/forum/threads/:threadId/posts', (req, res) => {
  const { threadId } = req.params
  try {
    const posts = db.prepare(`
      SELECT p.*, u.name as user_name, u.avatar as user_avatar, u.role as user_role
      FROM forum_posts p
      JOIN users u ON p.user_id = u.id
      WHERE p.thread_id = ?
      ORDER BY p.created_at ASC
    `).all(threadId)
    res.json({ posts })
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера' })
  }
})

// Написать сообщение
app.post('/api/v1/forum/threads/:threadId/posts', (req, res) => {
  const { threadId } = req.params
  const sessionId = req.cookies.sessionId
  if (!sessionId) return res.status(401).json({ error: 'Войдите, чтобы ответить' })
  const session = db.prepare('SELECT * FROM sessions WHERE id = ?').get(sessionId)
  if (!session) return res.status(401).json({ error: 'Сессия истекла' })

  const { text } = req.body
  if (!text || text.trim().length === 0) return res.status(400).json({ error: 'Введите текст' })

  try {
    db.prepare('INSERT INTO forum_posts (thread_id, user_id, text) VALUES (?, ?, ?)').run(threadId, session.user_id, text)
    res.json({ message: 'Сообщение отправлено' })
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера' })
  }
})

// Удалить сообщение (только для админа)
app.delete('/api/v1/forum/posts/:postId', (req, res) => {
  const { postId } = req.params
  const sessionId = req.cookies.sessionId
  if (!sessionId) return res.status(401).json({ error: 'Не авторизован' })
  const session = db.prepare('SELECT * FROM sessions WHERE id = ?').get(sessionId)
  if (!session) return res.status(401).json({ error: 'Сессия истекла' })
  const user = db.prepare('SELECT role FROM users WHERE id = ?').get(session.user_id)
  if (user.role !== 'admin') return res.status(403).json({ error: 'Нет прав' })

  try {
    db.prepare('DELETE FROM forum_posts WHERE id = ?').run(postId)
    res.json({ message: 'Удалено' })
  } catch (error) {
    res.status(500).json({ error: 'Ошибка' })
  }
})

// Удалить тему (только для админа)
app.delete('/api/v1/forum/threads/:threadId', (req, res) => {
  const { threadId } = req.params
  const sessionId = req.cookies.sessionId
  if (!sessionId) return res.status(401).json({ error: 'Не авторизован' })
  const session = db.prepare('SELECT * FROM sessions WHERE id = ?').get(sessionId)
  if (!session) return res.status(401).json({ error: 'Сессия истекла' })
  const user = db.prepare('SELECT role FROM users WHERE id = ?').get(session.user_id)
  if (user.role !== 'admin') return res.status(403).json({ error: 'Нет прав' })

  try {
    db.prepare('DELETE FROM forum_threads WHERE id = ?').run(threadId)
    res.json({ message: 'Удалено' })
  } catch (error) {
    res.status(500).json({ error: 'Ошибка' })
  }
})

// ==========================================
// 5. ВРЕМЕННЫЙ РОУТ ДЛЯ АДМИНКИ
// ==========================================
// ВАЖНО: Открой ссылку https://versta-api.de2.netrun.io/api/v1/set-admin в браузере, 
// чтобы сделать пользователя panarginkm@mail.ru админом. После этого можешь удалить этот роут.
app.get('/api/v1/set-admin', (req, res) => {
  try {
    db.prepare("UPDATE users SET role = 'admin' WHERE email = 'panarginkm@mail.ru'").run()
    res.json({ message: 'Пользователь panarginkm@mail.ru теперь админ!' })
  } catch (error) {
    res.status(500).json({ error: error.message })
  }
})

// ==========================================
// 6. ЗАПУСК
// ==========================================
app.listen(PORT, '0.0.0.0', () => {
  console.log(`Сервер запущен на http://0.0.0.0:${PORT}`)
})

// npm start
// Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass