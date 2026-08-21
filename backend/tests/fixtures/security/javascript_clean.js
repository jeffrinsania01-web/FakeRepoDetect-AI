// Clean JavaScript file - should not trigger findings

function processData(data) {
    return data.map(item => item.value * 2);
}

async function fetchUserData(userId) {
    const response = await fetch(`/api/users/${userId}`);
    return response.json();
}

class UserManager {
    constructor() {
        this.users = new Map();
    }

    addUser(user) {
        this.users.set(user.id, user);
    }

    getUser(id) {
        return this.users.get(id);
    }
}

const manager = new UserManager();
manager.addUser({ id: 1, name: "John" });

console.log("Application started");