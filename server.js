const express = require('express');
const cors = require('cors');
const multer = require('multer');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { createClient } = require('@supabase/supabase-js');
const cloudinary = require('cloudinary').v2;
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 5000;

// Supabase setup
const supabase = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_KEY);

// Cloudinary setup
cloudinary.config({
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
  api_key: process.env.CLOUDINARY_API_KEY,
  api_secret: process.env.CLOUDINARY_API_SECRET
});

app.use(cors());
app.use(express.json({ limit: '100mb' }));

const upload = multer({ storage: multer.memoryStorage() });
const JWT_SECRET = 'rogzz-secret-key-2024';

// Auth middleware
async function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ message: 'No token' });
  
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const { data: user, error } = await supabase
      .from('users')
      .select('*')
      .eq('id', decoded.id)
      .single();
    
    if (error || !user) return res.status(403).json({ message: 'Invalid token' });
    
    // Check if suspended
    const { data: suspended } = await supabase
      .from('suspended_users')
      .select('*')
      .eq('user_id', user.id)
      .single();
    
    if (suspended) return res.status(403).json({ message: 'Account suspended' });
    
    req.user = user;
    next();
  } catch (e) {
    res.status(403).json({ message: 'Invalid token' });
  }
}

// ========== AUTH ROUTES ==========
app.post('/api/auth/register', async (req, res) => {
  const { name, email, password, role, grade } = req.body;
  
  const { data: existing } = await supabase.from('users').select('id').eq('email', email).single();
  if (existing) return res.status(400).json({ message: 'Email exists' });
  
  const hashedPassword = bcrypt.hashSync(password, 10);
  const { data: user, error } = await supabase
    .from('users')
    .insert([{ name, email, password: hashedPassword, role, grade }])
    .select()
    .single();
  
  if (error) return res.status(500).json({ message: error.message });
  
  const token = jwt.sign({ id: user.id, email, role }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, user: { ...user, password: undefined } });
});

app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  
  const { data: user, error } = await supabase
    .from('users')
    .select('*')
    .eq('email', email)
    .single();
  
  if (error || !user || !bcrypt.compareSync(password, user.password)) {
    return res.status(401).json({ message: 'Invalid credentials' });
  }
  
  const { data: suspended } = await supabase
    .from('suspended_users')
    .select('*')
    .eq('user_id', user.id)
    .single();
  
  if (suspended) return res.status(403).json({ message: 'Account suspended' });
  
  const token = jwt.sign({ id: user.id, email, role: user.role }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, user: { ...user, password: undefined } });
});

// ========== POST ROUTES ==========
app.get('/api/posts', authenticateToken, async (req, res) => {
  const { data: posts, error } = await supabase
    .from('posts')
    .select('*, users!posts_user_id_fkey(name, avatar_url, verified)')
    .order('created_at', { ascending: false });
  
  if (error) return res.status(500).json({ message: error.message });
  res.json({ posts });
});

app.post('/api/posts', authenticateToken, upload.array('media', 10), async (req, res) => {
  const { content } = req.body;
  const mediaUrls = [];
  
  if (req.files) {
    for (const file of req.files) {
      const result = await cloudinary.uploader.upload(`data:${file.mimetype};base64,${file.buffer.toString('base64')}`, {
        folder: 'rogzz/posts'
      });
      mediaUrls.push(result.secure_url);
    }
  }
  
  const hashtags = content?.match(/#[\w]+/g)?.map(t => t.slice(1)) || [];
  const mentions = content?.match(/@[\w]+/g)?.map(m => m.slice(1)) || [];
  
  const { data: post, error } = await supabase
    .from('posts')
    .insert([{
      user_id: req.user.id,
      content,
      media_urls: mediaUrls,
      hashtags,
      mentions: []
    }])
    .select('*, users!posts_user_id_fkey(name, avatar_url, verified)')
    .single();
  
  if (error) return res.status(500).json({ message: error.message });
  res.json(post);
});

app.post('/api/posts/:id/like', authenticateToken, async (req, res) => {
  const { data: post } = await supabase.from('posts').select('likes').eq('id', req.params.id).single();
  if (!post) return res.status(404).json({ message: 'Post not found' });
  
  let likes = post.likes || [];
  const idx = likes.indexOf(req.user.id);
  
  if (idx === -1) {
    likes.push(req.user.id);
    if (post.user_id !== req.user.id) {
      await supabase.from('notifications').insert([{
        user_id: post.user_id,
        type: 'like',
        from_user_id: req.user.id,
        post_id: req.params.id
      }]);
    }
  } else {
    likes = likes.filter(id => id !== req.user.id);
  }
  
  await supabase.from('posts').update({ likes }).eq('id', req.params.id);
  res.json({ likes: likes.length, liked: idx === -1 });
});

// ========== STORIES ==========
app.get('/api/stories', authenticateToken, async (req, res) => {
  const { data: stories } = await supabase
    .from('stories')
    .select('*, users!stories_user_id_fkey(name, avatar_url)')
    .gt('expires_at', new Date().toISOString())
    .order('created_at', { ascending: false });
  
  res.json(stories || []);
});

app.post('/api/stories', authenticateToken, upload.single('media'), async (req, res) => {
  let mediaUrl = '';
  if (req.file) {
    const result = await cloudinary.uploader.upload(`data:${req.file.mimetype};base64,${req.file.buffer.toString('base64')}`, {
      folder: 'rogzz/stories'
    });
    mediaUrl = result.secure_url;
  }
  
  const { data: story } = await supabase
    .from('stories')
    .insert([{
      user_id: req.user.id,
      media_url: mediaUrl,
      media_type: req.file?.mimetype.startsWith('image/') ? 'image' : 'video',
      caption: req.body.caption,
      bg_color: req.body.bgColor,
      expires_at: new Date(Date.now() + 24*60*60*1000).toISOString()
    }])
    .select()
    .single();
  
  res.json(story);
});

// ========== MESSAGES ==========
app.get('/api/chats', authenticateToken, async (req, res) => {
  const { data: chats } = await supabase
    .from('chats')
    .select('*')
    .contains('participants', [req.user.id]);
  
  res.json(chats || []);
});

app.get('/api/chats/:id/messages', authenticateToken, async (req, res) => {
  const { data: messages } = await supabase
    .from('messages')
    .select('*')
    .eq('chat_id', req.params.id)
    .order('created_at', { ascending: true });
  
  await supabase.from('messages').update({ read: true }).eq('chat_id', req.params.id).neq('sender_id', req.user.id);
  res.json(messages || []);
});

app.post('/api/chats/:id/messages', authenticateToken, upload.fields([{ name: 'media' }, { name: 'voice' }]), async (req, res) => {
  let mediaUrl = '', voiceUrl = '';
  
  if (req.files?.media) {
    const result = await cloudinary.uploader.upload(`data:${req.files.media[0].mimetype};base64,${req.files.media[0].buffer.toString('base64')}`, {
      folder: 'rogzz/messages',
      resource_type: 'auto'
    });
    mediaUrl = result.secure_url;
  }
  
  if (req.files?.voice) {
    const result = await cloudinary.uploader.upload(`data:${req.files.voice[0].mimetype};base64,${req.files.voice[0].buffer.toString('base64')}`, {
      folder: 'rogzz/voice',
      resource_type: 'video'
    });
    voiceUrl = result.secure_url;
  }
  
  const { data: message } = await supabase
    .from('messages')
    .insert([{
      chat_id: req.params.id,
      sender_id: req.user.id,
      text: req.body.text,
      media_url: mediaUrl,
      voice_url: voiceUrl
    }])
    .select()
    .single();
  
  res.json(message);
});

// ========== NOTES ==========
app.get('/api/notes', authenticateToken, async (req, res) => {
  const { data: notes } = await supabase
    .from('notes')
    .select('*')
    .or(`user_id.eq.${req.user.id},shared_with.cs.{${req.user.id}}`);
  
  res.json(notes || []);
});

app.post('/api/notes', authenticateToken, async (req, res) => {
  const { data: note } = await supabase
    .from('notes')
    .insert([{
      user_id: req.user.id,
      title: req.body.title,
      content: req.body.content
    }])
    .select()
    .single();
  
  res.json(note);
});

// ========== SEED KENYAN STUDENTS ==========
app.post('/api/seed', async (req, res) => {
  const kenyanBoys = [
    { name: 'Brian Odhiambo', email: 'brian.o@rogzz.com', grade: '12A' },
    { name: 'Kevin Mwangi', email: 'kevin.m@rogzz.com', grade: '12A' },
    { name: 'Samuel Kimani', email: 'samuel.k@rogzz.com', grade: '11B' },
    { name: 'Peter Njoroge', email: 'peter.n@rogzz.com', grade: '12A' },
    { name: 'James Kamau', email: 'james.k@rogzz.com', grade: '10C' }
  ];
  
  for (const boy of kenyanBoys) {
    const { data: existing } = await supabase.from('users').select('id').eq('email', boy.email).single();
    if (!existing) {
      await supabase.from('users').insert([{
        name: boy.name,
        email: boy.email,
        password: bcrypt.hashSync('student123', 10),
        role: 'student',
        grade: boy.grade,
        verified: Math.random() > 0.5
      }]);
    }
  }
  
  // Admin account
  const { data: admin } = await supabase.from('users').select('id').eq('email', 'admin@rogzz.com').single();
  if (!admin) {
    await supabase.from('users').insert([{
      name: 'Administrator',
      email: 'admin@rogzz.com',
      password: bcrypt.hashSync('Admin123', 10),
      role: 'admin',
      verified: true
    }]);
  }
  
  res.json({ message: 'Database seeded!' });
});

// ========== START SERVER ==========
app.listen(PORT, '0.0.0.0', () => {
  console.log(`🚀 ROGZZ Server running on port ${PORT}`);
  console.log(`📡 Supabase connected: ${process.env.SUPABASE_URL}`);
});
