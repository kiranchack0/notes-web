const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(cors());
app.use(express.json());

// Database Connection
if (!process.env.MONGO_URI) {
    console.error("FATAL ERROR: MONGO_URI is not defined.");
    process.exit(1);
}

mongoose.connect(process.env.MONGO_URI)
    .then(() => console.log('Connected to MongoDB'))
    .catch(err => console.error('Could not connect to MongoDB:', err));

// Schemas
const userSchema = new mongoose.Schema({
    username: { type: String, required: true, unique: true },
    password: { type: String, required: true }
});

const noteSchema = new mongoose.Schema({
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    title: { type: String, required: true },
    text: { type: String, default: '' },
    createdAt: { type: Date, default: Date.now },
    updatedAt: { type: Date, default: Date.now }
});

// Ensure unique titles per user
noteSchema.index({ userId: 1, title: 1 }, { unique: true });

const User = mongoose.model('User', userSchema);
const Note = mongoose.model('Note', noteSchema);

// Auth Middleware
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1]; // Bearer TOKEN

    if (!token) return res.sendStatus(401);

    jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
        if (err) return res.sendStatus(403);
        req.user = user;
        next();
    });
};

// Routes

// Register
app.post('/register', async (req, res) => {
    try {
        const { username, password } = req.body;
        if (!username || !password) return res.status(400).send('Username and password required');

        const existingUser = await User.findOne({ username });
        if (existingUser) return res.status(400).send('Username already exists');

        const hashedPassword = await bcrypt.hash(password, 10);
        const user = new User({ username, password: hashedPassword });
        await user.save();

        res.status(201).send('User registered successfully');
    } catch (error) {
        res.status(500).send('Error registering user');
    }
});

// Login
app.post('/login', async (req, res) => {
    try {
        const { username, password } = req.body;
        const user = await User.findOne({ username });
        if (!user) return res.status(400).send('Cannot find user');

        if (await bcrypt.compare(password, user.password)) {
            const accessToken = jwt.sign({ _id: user._id, username: user.username }, process.env.JWT_SECRET, { expiresIn: '1h' });
            res.json({ accessToken });
        } else {
            res.status(400).send('Not Allowed');
        }
    } catch (error) {
        res.status(500).send('Error logging in');
    }
});

// Get Notes
app.get('/notes', authenticateToken, async (req, res) => {
    try {
        const notes = await Note.find({ userId: req.user._id }).sort({ updatedAt: -1 });
        res.json(notes);
    } catch (error) {
        res.status(500).send('Error fetching notes');
    }
});

// Create Note
app.post('/notes', authenticateToken, async (req, res) => {
    try {
        const { title, text } = req.body;

        if (!title) {
            return res.status(400).json({ error: 'Title is required' });
        }

        const note = new Note({
            userId: req.user._id,
            title,
            text: text || '',
            createdAt: Date.now(),
            updatedAt: Date.now()
        });
        await note.save();
        res.status(201).json(note);
    } catch (error) {
        if (error.code === 11000) {
            return res.status(400).json({ error: 'Note title must be unique.' });
        }
        res.status(500).send('Error saving note');
    }
});

// Update Note by ID (Title and Text)
app.put('/notes/:id', authenticateToken, async (req, res) => {
    try {
        const { title, text } = req.body;

        if (!title) {
            return res.status(400).json({ error: 'Title is required' });
        }

        const note = await Note.findOneAndUpdate(
            { _id: req.params.id, userId: req.user._id },
            {
                title: title,
                text: text || '',
                updatedAt: Date.now()
            },
            { new: true, runValidators: true }
        );

        if (!note) return res.status(404).send('Note not found');

        res.json(note);
    } catch (error) {
        if (error.code === 11000) {
            return res.status(400).json({ error: 'Note title must be unique.' });
        }
        console.error(error);
        res.status(500).send('Error updating note');
    }
});

// Delete Note by ID
app.delete('/notes/:id', authenticateToken, async (req, res) => {
    try {
        const note = await Note.findOneAndDelete({ _id: req.params.id, userId: req.user._id });
        if (!note) return res.status(404).json({ error: "Note not found" });
        res.json({ message: "Note deleted successfully" });
    } catch (error) {
        console.error(error);
        res.status(500).send('Error deleting note');
    }
});

app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
});
