from rest_framework import serializers
from .models import *

class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ('name',)

    def create(self, validated_data):
        Profile.objects.create()
        return User.objects.create(**validated_data)

    def update(self, instance, validated_data):
        Audit.objects.create(tag='u')
        return instance

class ArticleSerializer(serializers.ModelSerializer):
    class Meta:
        model = Article
        fields = ('title',)
