#OM VIGHNHARTAYE NAMO NAMAH :
# backend/app/modals/masters.py

from sqlalchemy import Column, Integer, String, ForeignKey, DateTime, Float, DECIMAL, Boolean, Numeric, Text
from sqlalchemy.orm import relationship
import datetime
from ..database.base_class import Base
from sqlalchemy.ext.declarative import declared_attr



   


class User(Base ):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    name = Column(String(20))
    username = Column(String(20), nullable=False, unique=True)
    password_hash = Column(String(255), nullable=False)
    email = Column(String(255), nullable=False, unique=True)
    phone = Column(String(10))
    role = Column(String(20), default="user")
    


