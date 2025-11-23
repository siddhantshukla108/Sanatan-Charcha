require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const multer = require('multer');
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'super_secret_key_change_this';

// Middleware
app.use(cors());
app.use(express.json());
// Serve uploaded files statically
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

// Ensure uploads directory exists
const uploadDir = './uploads';
if (!fs.existsSync(uploadDir)){
    fs.mkdirSync(uploadDir);
}

// --- MONGODB CONNECTION ---
mongoose.connect(process.env.MONGO_URI || 'mongodb://localhost:27017/my_blog_db')
  .then(() => console.log('MongoDB Connected'))
  .catch(err => console.log(err));

// --- MODELS ---

// 1. Admin Model
const adminSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true }
});
const Admin = mongoose.model('Admin', adminSchema);

// 2. Post Model (Blog)
const postSchema = new mongoose.Schema({
  title: { type: String, required: true },
  excerpt: String,
  content: String,
  mediaUrl: String, // Path to image/video
  mediaType: String, // 'image' or 'video'
  createdBy: String, // Admin email
  createdAt: { type: Date, default: Date.now }
});
const Post = mongoose.model('Post', postSchema);

// 3. Book Model (Library) -- NEW
const bookSchema = new mongoose.Schema({
  title: { type: String, required: true },
  author: { type: String, required: true },
  description: String,
  language: { type: String, default: 'Hindi' }, // e.g., Hindi, Sanskrit, English
  coverUrl: String, // Path to book cover image
  pdfUrl: String,   // Path to the actual PDF file
  uploadedBy: String, // Admin email
  createdAt: { type: Date, default: Date.now }
});
const Book = mongoose.model('Book', bookSchema);

// --- SEED ADMINS (Run once on startup) ---
const seedAdmins = async () => {
  
  const admins = [
    { 
      email: process.env.ADMIN_EMAIL, 
      password: process.env.ADMIN_PASS 
    }
  ];

  for (let admin of admins) {
    const exists = await Admin.findOne({ email: admin.email });
    if (!exists) {
      const hashedPassword = await bcrypt.hash(admin.password, 10);
      await Admin.create({ email: admin.email, password: hashedPassword });
      console.log(`Admin created: ${admin.email}`);
    }
  }
};
seedAdmins();

// --- FILE UPLOAD CONFIG (Multer) ---
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, 'uploads/');
  },
  filename: (req, file, cb) => {
    // Clean filename to prevent issues
    const cleanName = file.originalname.replace(/\s+/g, '-');
    cb(null, Date.now() + '-' + cleanName);
  }
});

// Filter: Accept Images (Blog/Covers) AND PDFs (Books)
const fileFilter = (req, file, cb) => {
  const allowedMimeTypes = [
    'image/jpeg', 
    'image/png', 
    'image/webp', 
    'video/mp4', 
    'application/pdf'
  ];
  
  if (allowedMimeTypes.includes(file.mimetype)) {
    cb(null, true);
  } else {
    cb(new Error('Invalid file type. Only Images, MP4 Videos, and PDFs are allowed.'), false);
  }
};

const upload = multer({ storage, fileFilter });

// --- AUTH MIDDLEWARE ---
const verifyToken = (req, res, next) => {
  const token = req.headers['authorization'];
  if (!token) return res.status(403).json({ message: 'No token provided' });

  jwt.verify(token, JWT_SECRET, (err, decoded) => {
    if (err) return res.status(401).json({ message: 'Unauthorized' });
    req.user = decoded;
    next();
  });
};

// --- ROUTES ---

// === AUTH ROUTES ===
app.post('/api/admin/login', async (req, res) => {
  const { email, password } = req.body;
  try {
    const admin = await Admin.findOne({ email });
    if (!admin) return res.status(404).json({ message: 'Admin not found' });

    const isMatch = await bcrypt.compare(password, admin.password);
    if (!isMatch) return res.status(400).json({ message: 'Invalid credentials' });

    const token = jwt.sign({ id: admin._id, email: admin.email }, JWT_SECRET, { expiresIn: '24h' });
    res.json({ token, email: admin.email });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// === BLOG ROUTES ===

// Get All Posts
app.get('/api/content', async (req, res) => {
  try {
    const posts = await Post.find().sort({ createdAt: -1 });
    res.json(posts);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Upload Blog Post
app.post('/api/admin/upload', verifyToken, upload.single('media'), async (req, res) => {
  try {
    const { title, excerpt, content } = req.body;
    let mediaUrl = '';
    let mediaType = '';

    if (req.file) {
      mediaUrl = `/uploads/${req.file.filename}`;
      mediaType = req.file.mimetype.startsWith('video') ? 'video' : 'image';
    }

    const newPost = new Post({
      title,
      excerpt,
      content,
      mediaUrl,
      mediaType,
      createdBy: req.user.email
    });

    await newPost.save();
    res.status(201).json({ message: 'Post created successfully', post: newPost });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Edit Blog Post
app.put('/api/admin/edit/:id', verifyToken, upload.single('media'), async (req, res) => {
  try {
    const { title, excerpt, content } = req.body;
    const updateData = { title, excerpt, content };

    if (req.file) {
      updateData.mediaUrl = `/uploads/${req.file.filename}`;
      updateData.mediaType = req.file.mimetype.startsWith('video') ? 'video' : 'image';
    }

    const updatedPost = await Post.findByIdAndUpdate(req.params.id, updateData, { new: true });
    res.json({ message: 'Post updated', post: updatedPost });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Delete Blog Post
app.delete('/api/admin/delete/:id', verifyToken, async (req, res) => {
  try {
    await Post.findByIdAndDelete(req.params.id);
    res.json({ message: 'Post deleted successfully' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// === LIBRARY ROUTES (NEW) ===

// 1. Get All Books
app.get('/api/books', async (req, res) => {
  try {
    const books = await Book.find().sort({ createdAt: -1 });
    res.json(books);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 2. Upload Book (Requires 'cover' and 'pdf' files)
app.post('/api/books/upload', verifyToken, upload.fields([{ name: 'cover', maxCount: 1 }, { name: 'pdf', maxCount: 1 }]), async (req, res) => {
  try {
    const { title, author, description, language } = req.body;

    // Validation: Check if both files are uploaded
    if (!req.files || !req.files['cover'] || !req.files['pdf']) {
      return res.status(400).json({ message: 'Both Cover Image and PDF file are required.' });
    }

    const newBook = new Book({
      title,
      author,
      description,
      language,
      coverUrl: `/uploads/${req.files['cover'][0].filename}`,
      pdfUrl: `/uploads/${req.files['pdf'][0].filename}`,
      uploadedBy: req.user.email
    });

    await newBook.save();
    res.status(201).json({ message: 'Book uploaded successfully', book: newBook });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: err.message });
  }
});

// 3. Delete Book
app.delete('/api/books/delete/:id', verifyToken, async (req, res) => {
  try {
    const book = await Book.findById(req.params.id);
    if (!book) return res.status(404).json({ message: 'Book not found' });

    // (Optional) Delete physical files to save space
    // const coverPath = path.join(__dirname, book.coverUrl);
    // const pdfPath = path.join(__dirname, book.pdfUrl);
    // if (fs.existsSync(coverPath)) fs.unlinkSync(coverPath);
    // if (fs.existsSync(pdfPath)) fs.unlinkSync(pdfPath);

    await Book.findByIdAndDelete(req.params.id);
    res.json({ message: 'Book deleted successfully' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});


// --- Message Model & Route (Add to server.js) ---
const messageSchema = new mongoose.Schema({
  name: String,
  email: String,
  message: String,
  date: { type: Date, default: Date.now }
});
const Message = mongoose.model('Message', messageSchema);

app.post('/api/contact', async (req, res) => {
  try {
    const { name, email, message } = req.body;
    await Message.create({ name, email, message });
    res.json({ success: true, message: 'Message received!' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET Messages (Protected - Admin only)
app.get('/api/contact', verifyToken, async (req, res) => {
  try {
    const messages = await Message.find().sort({ date: -1 });
    res.json(messages);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.listen(PORT, () => console.log(`Server running on port ${PORT}`));