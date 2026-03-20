from flask_admin.contrib.sqla import ModelView

class UserAdmin(ModelView):
    column_list = ['id', 'name', 'email', 'active']

class RoleAdmin(ModelView):
    column_list = ['id', 'name', 'description']